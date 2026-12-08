package api

// handlers_wave2.go — Wave 2 CMDB/HD/compliance: ticket↔asset, asset relations,
// my-assets, whistleblower channel, quiet-hours helpers.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

var assetRelationTypes = map[string]bool{
	"depends_on": true, "contains": true, "connected_to": true, "backed_up_by": true,
	"licensed_by": true, "owned_by_user": true, "located_in": true, "other": true,
}

// ---------- Ticket ↔ asset ----------

func (s *Server) handleHDTicketAssetsList(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	tid, _ := requestScope(r)
	var ok bool
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&ok)
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, a.tag, a.name, a.serial, a.category, a.owner, ta.linked_at, COALESCE(ta.note,'')
		FROM hd_ticket_assets ta
		JOIN assets a ON a.id=ta.asset_id
		WHERE ta.ticket_id=$1::uuid
		ORDER BY a.name`, ticketID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tag, name, serial, cat, owner, note string
		var linkedAt time.Time
		if err := rows.Scan(&id, &tag, &name, &serial, &cat, &owner, &linkedAt, &note); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tag": tag, "name": name, "serial": serial, "category": cat,
			"owner": owner, "linked_at": linkedAt, "note": note,
		})
	}
	writeJSON(w, 200, map[string]any{"assets": nz(list)})
}

func (s *Server) handleHDTicketAssetLink(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	var req struct {
		AssetID string `json:"asset_id"`
		Note    string `json:"note"`
	}
	if !decode(w, r, &req) {
		return
	}
	assetID := strings.TrimSpace(req.AssetID)
	if !reUUID.MatchString(assetID) {
		writeErr(w, 400, "bad_asset", "Nieprawidłowy identyfikator zasobu.")
		return
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	note := trunc(strings.TrimSpace(req.Note), 500)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tTenant, aTenant string
		if err := tx.QueryRow(r.Context(), `
			SELECT COALESCE(tenant_id::text,'') FROM hd_tickets
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&tTenant); err != nil {
			return audit.Entry{}, err
		}
		if err := tx.QueryRow(r.Context(), `
			SELECT COALESCE(tenant_id::text,'') FROM assets
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, assetID, tid).Scan(&aTenant); err != nil {
			return audit.Entry{}, err
		}
		if tTenant != "" && aTenant != "" && tTenant != aTenant {
			return audit.Entry{}, userErr{400, "tenant_mismatch", "Zasób i zgłoszenie muszą należeć do tego samego klienta."}
		}
		_, err := tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_assets (ticket_id, asset_id, linked_by, note)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4)
			ON CONFLICT (ticket_id, asset_id) DO UPDATE SET note=EXCLUDED.note`,
			ticketID, assetID, uid, note)
		return audit.Entry{
			Action: "helpdesk.ticket.asset_link", ObjectType: "hd_ticket", ObjectID: ticketID,
			Details: map[string]any{"asset_id": assetID},
		}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true})
}

func (s *Server) handleHDTicketAssetUnlink(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	assetID := chi.URLParam(r, "assetID")
	if !reUUID.MatchString(ticketID) || !reUUID.MatchString(assetID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ok bool
		if err := tx.QueryRow(r.Context(), `
			SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&ok); err != nil {
			return audit.Entry{}, err
		}
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM hd_ticket_assets WHERE ticket_id=$1::uuid AND asset_id=$2::uuid`, ticketID, assetID)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{
			Action: "helpdesk.ticket.asset_unlink", ObjectType: "hd_ticket", ObjectID: ticketID,
			Details: map[string]any{"asset_id": assetID},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- My assets / owner bind / duplicate ----------

func (s *Server) handleMyAssets(w http.ResponseWriter, r *http.Request) {
	u := current(r).User
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, COALESCE(a.tenant_id::text,''), a.tag, a.name, a.serial, a.owner,
		       a.location, a.category, a.notes, a.created_at,
		       COALESCE(t.name,'') AS tenant_name
		FROM assets a
		LEFT JOIN tenants t ON t.id=a.tenant_id
		WHERE a.owner_user_id=$1::uuid
		  AND ($2='' OR a.tenant_id=$2::uuid)
		ORDER BY a.name LIMIT 500`, u.ID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenID, tag, name, serial, owner, loc, cat, notes, tenName string
		var created time.Time
		if err := rows.Scan(&id, &tenID, &tag, &name, &serial, &owner, &loc, &cat, &notes, &created, &tenName); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "tag": tag, "name": name, "serial": serial,
			"owner": owner, "location": loc, "category": cat, "notes": notes,
			"created_at": created, "tenant_name": tenName,
		})
	}
	writeJSON(w, 200, map[string]any{"assets": nz(list)})
}

func (s *Server) handleAssetPatchOwner(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	var req struct {
		OwnerUserID *string `json:"owner_user_id"`
		Owner       *string `json:"owner"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var exists bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).Scan(&exists); e != nil {
			return audit.Entry{}, e
		}
		if req.OwnerUserID != nil {
			raw := strings.TrimSpace(*req.OwnerUserID)
			if raw == "" {
				if _, e := tx.Exec(r.Context(), `UPDATE assets SET owner_user_id=NULL, updated_at=now() WHERE id=$1::uuid`, id); e != nil {
					return audit.Entry{}, e
				}
			} else if !reUUID.MatchString(raw) {
				return audit.Entry{}, userErr{400, "bad_owner", "Nieprawidłowy identyfikator użytkownika."}
			} else if _, e := tx.Exec(r.Context(), `UPDATE assets SET owner_user_id=$2::uuid, updated_at=now() WHERE id=$1::uuid`, id, raw); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Owner != nil {
			owner := cleanText(*req.Owner, 128)
			if _, e := tx.Exec(r.Context(), `UPDATE assets SET owner=$2, updated_at=now() WHERE id=$1::uuid`, id, owner); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "assets.patch_owner", ObjectType: "asset", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAssetDuplicate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	tid, _ := requestScope(r)
	var newID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO assets (tenant_id, branch_id, agent_id, tag, name, serial, owner, owner_user_id, location, category, notes, meta)
			SELECT tenant_id, branch_id, NULL, CASE WHEN tag='' THEN '' ELSE tag || '-copy' END,
			       name || ' (kopia)', '', owner, owner_user_id, location, category, notes, meta
			FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)
			RETURNING id::text`, id, tid).Scan(&newID)
		return audit.Entry{
			Action: "assets.duplicate", ObjectType: "asset", ObjectID: newID,
			Details: map[string]any{"source_id": id},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": newID})
}

func (s *Server) handleAssetDuplicateBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs      []string `json:"ids"`
		TOTPCode string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, 400, "bad_ids", "ids wymagane")
		return
	}
	if len(req.IDs) > 50 {
		writeErr(w, 400, "too_many", "max 50 zasobów naraz")
		return
	}
	tid, _ := requestScope(r)
	var created []string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, id := range req.IDs {
			id = strings.TrimSpace(id)
			if !reUUID.MatchString(id) {
				continue
			}
			var newID string
			e := tx.QueryRow(r.Context(), `
				INSERT INTO assets (tenant_id, branch_id, agent_id, tag, name, serial, owner, owner_user_id, location, category, notes, meta)
				SELECT tenant_id, branch_id, NULL, CASE WHEN tag='' THEN '' ELSE tag || '-copy' END,
				       name || ' (kopia)', '', owner, owner_user_id, location, category, notes, meta
				FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)
				RETURNING id::text`, id, tid).Scan(&newID)
			if e != nil {
				return audit.Entry{}, e
			}
			created = append(created, newID)
		}
		if len(created) == 0 {
			return audit.Entry{}, userErr{400, "bad_ids", "Brak poprawnych UUID zasobów."}
		}
		return audit.Entry{
			Action: "assets.duplicate_bulk", ObjectType: "asset", ObjectID: created[0],
			Details: map[string]any{"source_ids": req.IDs, "created": created, "count": len(created)},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "ids": created, "count": len(created)})
}

// ---------- Asset relations ----------

func (s *Server) handleAssetRelationsList(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	tid, _ := requestScope(r)
	var ok bool
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT true FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).Scan(&ok)
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT r.id::text, r.relation_type, r.label,
		       COALESCE(r.to_asset_id::text,''), COALESCE(ta.name,''), COALESCE(ta.tag,''),
		       COALESCE(r.to_user_id::text,''), COALESCE(u.email,''),
		       COALESCE(r.to_license_id::text,''), COALESCE(l.name,''),
		       r.created_at
		FROM asset_relations r
		LEFT JOIN assets ta ON ta.id=r.to_asset_id
		LEFT JOIN users u ON u.id=r.to_user_id
		LEFT JOIN software_licenses l ON l.id=r.to_license_id
		WHERE r.from_asset_id=$1::uuid
		ORDER BY r.created_at DESC`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var rid, rtype, label, toAsset, toName, toTag, toUser, toEmail, toLic, licName string
		var created time.Time
		if err := rows.Scan(&rid, &rtype, &label, &toAsset, &toName, &toTag, &toUser, &toEmail, &toLic, &licName, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": rid, "relation_type": rtype, "label": label,
			"to_asset_id": toAsset, "to_asset_name": toName, "to_asset_tag": toTag,
			"to_user_id": toUser, "to_user_email": toEmail,
			"to_license_id": toLic, "to_license_name": licName,
			"created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"relations": nz(list), "types": []string{
		"depends_on", "contains", "connected_to", "backed_up_by", "licensed_by", "owned_by_user", "located_in", "other",
	}})
}

func (s *Server) handleAssetRelationCreate(w http.ResponseWriter, r *http.Request) {
	fromID := chi.URLParam(r, "id")
	if !reUUID.MatchString(fromID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	var req struct {
		RelationType string `json:"relation_type"`
		ToAssetID    string `json:"to_asset_id"`
		ToUserID     string `json:"to_user_id"`
		ToLicenseID  string `json:"to_license_id"`
		Label        string `json:"label"`
	}
	if !decode(w, r, &req) {
		return
	}
	rtype := strings.TrimSpace(req.RelationType)
	if !assetRelationTypes[rtype] {
		writeErr(w, 400, "bad_type", "Nieobsługiwany typ relacji.")
		return
	}
	toAsset := strings.TrimSpace(req.ToAssetID)
	toUser := strings.TrimSpace(req.ToUserID)
	toLic := strings.TrimSpace(req.ToLicenseID)
	if toAsset == "" && toUser == "" && toLic == "" {
		writeErr(w, 400, "bad_target", "Wymagany cel relacji (asset / user / license).")
		return
	}
	if toAsset != "" && !reUUID.MatchString(toAsset) {
		writeErr(w, 400, "bad_asset", "Nieprawidłowy identyfikator zasobu docelowego.")
		return
	}
	if toUser != "" && !reUUID.MatchString(toUser) {
		writeErr(w, 400, "bad_user", "Nieprawidłowy identyfikator użytkownika.")
		return
	}
	if toLic != "" && !reUUID.MatchString(toLic) {
		writeErr(w, 400, "bad_license", "Nieprawidłowy identyfikator licencji.")
		return
	}
	if toAsset != "" && toAsset == fromID {
		writeErr(w, 400, "self_relation", "Nie można powiązać zasobu z samym sobą.")
		return
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	label := cleanText(req.Label, 200)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var assetTenant string
		if e := tx.QueryRow(r.Context(), `
			SELECT COALESCE(tenant_id::text,'') FROM assets
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, fromID, tid).Scan(&assetTenant); e != nil {
			return audit.Entry{}, e
		}
		var tenPtr *string
		if assetTenant != "" {
			tenPtr = &assetTenant
		}
		var toA, toU, toL *string
		if toAsset != "" {
			toA = &toAsset
		}
		if toUser != "" {
			toU = &toUser
		}
		if toLic != "" {
			toL = &toLic
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO asset_relations (tenant_id, from_asset_id, relation_type, to_asset_id, to_user_id, to_license_id, label, created_by)
			VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8::uuid)
			RETURNING id::text`,
			tenPtr, fromID, rtype, toA, toU, toL, label, uid,
		).Scan(&id)
		return audit.Entry{
			Action: "assets.relation.create", ObjectType: "asset_relation", ObjectID: id,
			Details: map[string]any{"from": fromID, "type": rtype},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) handleAssetRelationDelete(w http.ResponseWriter, r *http.Request) {
	fromID := chi.URLParam(r, "id")
	relID := chi.URLParam(r, "relID")
	if !reUUID.MatchString(fromID) || !reUUID.MatchString(relID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM asset_relations r
			USING assets a
			WHERE r.id=$1::uuid AND r.from_asset_id=$2::uuid AND a.id=r.from_asset_id
			  AND ($3='' OR a.tenant_id=$3::uuid)`, relID, fromID, tid)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "assets.relation.delete", ObjectType: "asset_relation", ObjectID: relID}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleAssetRelationGraph returns CMDB nodes/edges for SPA visualization.
// Query: root=<asset uuid> (optional neighborhood), depth=1..6 (default 2), limit=edges cap.
func (s *Server) handleAssetRelationGraph(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	root := strings.TrimSpace(r.URL.Query().Get("root"))
	if root != "" && !reUUID.MatchString(root) {
		writeErr(w, 400, "bad_root", "Nieprawidłowy identyfikator zasobu źródłowego.")
		return
	}
	depth := 2
	if v := strings.TrimSpace(r.URL.Query().Get("depth")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 6 {
			depth = n
		}
	}
	limit := 300
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 10 && n <= 1000 {
			limit = n
		}
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT r.id::text, r.relation_type, COALESCE(r.label,''),
		       r.from_asset_id::text,
		       COALESCE(fa.name,''), COALESCE(fa.tag,''), COALESCE(fa.category,''),
		       COALESCE(r.to_asset_id::text,''),
		       COALESCE(ta.name,''), COALESCE(ta.tag,''), COALESCE(ta.category,''),
		       COALESCE(r.to_user_id::text,''), COALESCE(u.email,''),
		       COALESCE(r.to_license_id::text,''), COALESCE(l.name,'')
		FROM asset_relations r
		JOIN assets fa ON fa.id = r.from_asset_id
		LEFT JOIN assets ta ON ta.id = r.to_asset_id
		LEFT JOIN users u ON u.id = r.to_user_id
		LEFT JOIN software_licenses l ON l.id = r.to_license_id
		WHERE ($1='' OR fa.tenant_id=$1::uuid OR r.tenant_id=$1::uuid)
		ORDER BY r.created_at DESC
		LIMIT 2000`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	type rawEdge struct {
		id, rtype, label                                                   string
		fromID, fromName, fromTag, fromCat                                 string
		toAsset, toName, toTag, toCat, toUser, toEmail, toLic, toLicName string
	}
	var raw []rawEdge
	for rows.Next() {
		var e rawEdge
		if err := rows.Scan(&e.id, &e.rtype, &e.label,
			&e.fromID, &e.fromName, &e.fromTag, &e.fromCat,
			&e.toAsset, &e.toName, &e.toTag, &e.toCat,
			&e.toUser, &e.toEmail, &e.toLic, &e.toLicName); err != nil {
			s.internalErr(w, r, err)
			return
		}
		raw = append(raw, e)
	}

	nodeKey := func(kind, id string) string { return kind + ":" + id }
	nodes := map[string]map[string]any{}
	addNode := func(kind, id, label, tag, category string) string {
		if id == "" {
			return ""
		}
		k := nodeKey(kind, id)
		if _, ok := nodes[k]; !ok {
			nodes[k] = map[string]any{
				"id": k, "kind": kind, "ref_id": id,
				"label": label, "tag": tag, "category": category,
			}
		}
		return k
	}

	type edgeOut struct {
		ID, From, To, Type, Label string
	}
	var allEdges []edgeOut
	adj := map[string][]string{}
	for _, e := range raw {
		from := addNode("asset", e.fromID, e.fromName, e.fromTag, e.fromCat)
		var to string
		switch {
		case e.toAsset != "":
			to = addNode("asset", e.toAsset, e.toName, e.toTag, e.toCat)
		case e.toUser != "":
			to = addNode("user", e.toUser, e.toEmail, "", "user")
		case e.toLic != "":
			to = addNode("license", e.toLic, e.toLicName, "", "license")
		}
		if from == "" || to == "" {
			continue
		}
		allEdges = append(allEdges, edgeOut{ID: e.id, From: from, To: to, Type: e.rtype, Label: e.label})
		adj[from] = append(adj[from], to)
		adj[to] = append(adj[to], from)
	}

	keep := map[string]bool{}
	if root != "" {
		start := nodeKey("asset", root)
		if _, ok := nodes[start]; !ok {
			// Root may have no relations yet — still expose the asset as a single node.
			var name, tag, cat string
			_ = s.Store.DB.QueryRow(r.Context(), `
				SELECT COALESCE(name,''), COALESCE(tag,''), COALESCE(category,'')
				FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, root, tid).Scan(&name, &tag, &cat)
			if name == "" && tag == "" && cat == "" {
				writeErr(w, 404, "not_found", "Nie znaleziono zasobu źródłowego.")
				return
			}
			addNode("asset", root, name, tag, cat)
		}
		type qitem struct {
			id    string
			depth int
		}
		q := []qitem{{start, 0}}
		keep[start] = true
		for len(q) > 0 {
			cur := q[0]
			q = q[1:]
			if cur.depth >= depth {
				continue
			}
			for _, n := range adj[cur.id] {
				if keep[n] {
					continue
				}
				keep[n] = true
				q = append(q, qitem{n, cur.depth + 1})
			}
		}
	} else {
		for k := range nodes {
			keep[k] = true
		}
	}

	var outNodes []map[string]any
	for k, n := range nodes {
		if keep[k] {
			outNodes = append(outNodes, n)
		}
	}
	var outEdges []map[string]any
	truncated := false
	for _, e := range allEdges {
		if !keep[e.From] || !keep[e.To] {
			continue
		}
		if len(outEdges) >= limit {
			truncated = true
			break
		}
		outEdges = append(outEdges, map[string]any{
			"id": e.ID, "from": e.From, "to": e.To,
			"relation_type": e.Type, "label": e.Label,
		})
	}
	writeJSON(w, 200, map[string]any{
		"nodes": nz(outNodes), "edges": nz(outEdges),
		"root": root, "depth": depth, "truncated": truncated,
		"node_count": len(outNodes), "edge_count": len(outEdges),
	})
}

// ---------- Whistleblower ----------

func (s *Server) handleWhistleblowerPublicPolicy(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimSpace(r.URL.Query().Get("slug"))
	if slug == "" {
		slug = "default"
	}
	var id, title, body string
	var enabled bool
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, title, body_md, enabled
		FROM whistleblower_policies
		WHERE public_slug=$1 AND enabled
		  AND length(trim(COALESCE(body_md,''))) > 0
		ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END,
		         length(trim(body_md)) DESC
		LIMIT 1`, slug).Scan(&id, &title, &body, &enabled)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"title": "Zgłoszenia naruszeń",
			"body_md": "Możesz anonimowo zgłosić naruszenie. Retaliacja jest zabroniona.",
			"slug": slug, "enabled": true,
		})
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "title": title, "body_md": body, "slug": slug, "enabled": enabled})
}

func (s *Server) handleWhistleblowerPublicSubmit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slug         string `json:"slug"`
		Subject      string `json:"subject"`
		Body         string `json:"body"`
		Category     string `json:"category"`
		ContactEmail string `json:"contact_email"`
	}
	if !decode(w, r, &req) {
		return
	}
	subject := cleanText(req.Subject, 255)
	if subject == "" {
		writeErr(w, 400, "bad_subject", "Temat jest wymagany.")
		return
	}
	body := trunc(strings.TrimSpace(req.Body), 20000)
	if body == "" {
		writeErr(w, 400, "bad_body", "Treść zgłoszenia jest wymagana.")
		return
	}
	slug := strings.TrimSpace(req.Slug)
	if slug == "" {
		slug = "default"
	}
	cat := cleanText(req.Category, 64)
	if cat == "" {
		cat = "other"
	}
	email := cleanText(req.ContactEmail, 200)
	var policyID, tenantID *string
	var pid, tid string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,'')
		FROM whistleblower_policies
		WHERE public_slug=$1 AND enabled
		ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END
		LIMIT 1`, slug).Scan(&pid, &tid)
	if err == nil {
		policyID = &pid
		if tid != "" {
			tenantID = &tid
		}
	}
	var id string
	err = s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO whistleblower_reports (tenant_id, policy_id, subject, body, category, contact_email)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`,
		tenantID, policyID, subject, body, cat, email).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "public", ActorID: "whistleblower", Action: "whistleblower.submit",
		ObjectType: "whistleblower_report", ObjectID: id, Result: "ok",
		Details: map[string]any{"slug": slug, "category": cat},
	})
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleWhistleblowerReportsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), subject, category, status,
		       contact_email, created_at, updated_at
		FROM whistleblower_reports
		WHERE ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)
		  AND ($2='' OR status=$2)
		ORDER BY created_at DESC LIMIT 500`, tid, status)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, subject, cat, st, email string
		var created, updated time.Time
		if err := rows.Scan(&id, &ten, &subject, &cat, &st, &email, &created, &updated); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "subject": subject, "category": cat, "status": st,
			"contact_email": email, "created_at": created, "updated_at": updated,
		})
	}
	writeJSON(w, 200, map[string]any{"reports": nz(list)})
}

func (s *Server) handleWhistleblowerReportGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	tid, _ := requestScope(r)
	var rid, ten, subject, body, cat, st, email string
	var created, updated time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), subject, body, category, status,
		       contact_email, created_at, updated_at
		FROM whistleblower_reports
		WHERE id=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, id, tid).
		Scan(&rid, &ten, &subject, &body, &cat, &st, &email, &created, &updated)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": rid, "tenant_id": ten, "subject": subject, "body": body, "category": cat,
		"status": st, "contact_email": email, "created_at": created, "updated_at": updated,
	})
}

func (s *Server) handleWhistleblowerReportPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if !decode(w, r, &req) {
		return
	}
	st := strings.TrimSpace(req.Status)
	if st != "new" && st != "reviewing" && st != "closed" {
		writeErr(w, 400, "bad_status", "Status: new, reviewing lub closed.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			UPDATE whistleblower_reports SET status=$2, updated_at=now()
			WHERE id=$1::uuid AND ($3='' OR tenant_id IS NULL OR tenant_id=$3::uuid)`, id, st, tid)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "whistleblower.patch", ObjectType: "whistleblower_report", ObjectID: id,
			Details: map[string]any{"status": st}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleWhistleblowerPolicyGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	var id, title, body, slug string
	var enabled, requireAck bool
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, title, body_md, public_slug, enabled, require_ack
		FROM whistleblower_policies
		WHERE ($1='' AND tenant_id IS NULL) OR ($1<>'' AND (tenant_id=$1::uuid OR tenant_id IS NULL))
		ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END
		LIMIT 1`, tid).Scan(&id, &title, &body, &slug, &enabled, &requireAck)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"title": "Polityka zgłoszeń naruszeń", "body_md": "", "public_slug": "default",
			"enabled": true, "require_ack": false, "public_url": "/sygnalista",
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": id, "title": title, "body_md": body, "public_slug": slug,
		"enabled": enabled, "require_ack": requireAck, "public_url": "/sygnalista?slug=" + slug,
	})
}

func (s *Server) handleWhistleblowerPolicyPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title      string `json:"title"`
		BodyMD     string `json:"body_md"`
		PublicSlug string `json:"public_slug"`
		Enabled    *bool  `json:"enabled"`
		RequireAck *bool  `json:"require_ack"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	title := cleanText(req.Title, 255)
	if title == "" {
		title = "Polityka zgłoszeń naruszeń"
	}
	body := trunc(strings.TrimSpace(req.BodyMD), 50000)
	slug := cleanText(req.PublicSlug, 64)
	if slug == "" {
		slug = "default"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	requireAck := false
	if req.RequireAck != nil {
		requireAck = *req.RequireAck
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenPtr *string
		if tid != "" {
			tenPtr = &tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO whistleblower_policies (tenant_id, title, body_md, public_slug, enabled, require_ack, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, now())
			ON CONFLICT (tenant_id, public_slug) DO UPDATE
			  SET title=EXCLUDED.title, body_md=EXCLUDED.body_md, enabled=EXCLUDED.enabled,
			      require_ack=EXCLUDED.require_ack, updated_at=now()
			RETURNING id::text`, tenPtr, title, body, slug, enabled, requireAck).Scan(&id)
		// Global policy (NULL tenant) uses partial unique index — upsert via UPDATE if insert conflicts oddly.
		if e != nil && tid == "" {
			e = tx.QueryRow(r.Context(), `
				UPDATE whistleblower_policies
				SET title=$2, body_md=$3, enabled=$4, require_ack=$5, updated_at=now()
				WHERE tenant_id IS NULL AND public_slug=$1
				RETURNING id::text`, slug, title, body, enabled, requireAck).Scan(&id)
			if e != nil {
				e = tx.QueryRow(r.Context(), `
					INSERT INTO whistleblower_policies (tenant_id, title, body_md, public_slug, enabled, require_ack)
					VALUES (NULL, $1, $2, $3, $4, $5) RETURNING id::text`,
					title, body, slug, enabled, requireAck).Scan(&id)
			}
		}
		return audit.Entry{Action: "whistleblower.policy.put", ObjectType: "whistleblower_policy", ObjectID: id}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// quietHoursActive reports whether now falls inside rule quiet_hours window.
// Schema: {"days":[0-6 or 1-7], "start_min":0-1439, "end_min":0-1439, "tz":"Europe/Warsaw"}
// Empty / missing days or both minutes 0 → inactive.
func quietHoursActive(raw []byte, now time.Time) bool {
	if len(raw) == 0 || string(raw) == "{}" || string(raw) == "null" {
		return false
	}
	var qh struct {
		Days     []int  `json:"days"`
		StartMin int    `json:"start_min"`
		EndMin   int    `json:"end_min"`
		TZ       string `json:"tz"`
	}
	if json.Unmarshal(raw, &qh) != nil {
		return false
	}
	if len(qh.Days) == 0 {
		return false
	}
	if qh.StartMin == 0 && qh.EndMin == 0 {
		return false
	}
	loc := time.Local
	if qh.TZ != "" {
		if l, err := time.LoadLocation(qh.TZ); err == nil {
			loc = l
		}
	}
	local := now.In(loc)
	dow := int(local.Weekday()) // 0=Sunday
	dayOK := false
	for _, d := range qh.Days {
		if d == dow || d == dow+1 /* 1=Mon..7=Sun style */ || (d == 7 && dow == 0) {
			dayOK = true
			break
		}
	}
	if !dayOK {
		return false
	}
	mins := local.Hour()*60 + local.Minute()
	if qh.StartMin == qh.EndMin {
		return true
	}
	if qh.StartMin < qh.EndMin {
		return mins >= qh.StartMin && mins < qh.EndMin
	}
	// Overnight window (e.g. 22:00–06:00).
	return mins >= qh.StartMin || mins < qh.EndMin
}
