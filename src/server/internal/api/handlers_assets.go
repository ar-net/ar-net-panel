package api

// handlers_assets.go — IT Asset Registry module: assets CRUD, software_patterns CRUD.
// Thin CRUD layer over the `assets` and `software_patterns` tables from migration 00038.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

// ---------- Assets ----------

// handleAssetList returns all assets scoped to the current tenant/branch.
func (s *Server) handleAssetList(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	q := r.URL.Query()
	category := strings.TrimSpace(q.Get("category"))

	args := []any{}
	where := []string{"1=1"}
	n := 1

	if tid != "" {
		where = append(where, "a.tenant_id=$"+itoa(n)+"::uuid")
		args = append(args, tid)
		n++
	}
	if bid != "" {
		where = append(where, "a.branch_id=$"+itoa(n)+"::uuid")
		args = append(args, bid)
		n++
	}
	if category != "" {
		where = append(where, "a.category=$"+itoa(n))
		args = append(args, category)
		n++
	}
	_ = n

	sql := `
		SELECT a.id::text, COALESCE(a.tenant_id::text,''), COALESCE(a.branch_id::text,''),
		       COALESCE(a.agent_id::text,''), a.tag, a.name, a.serial, a.owner,
		       a.location, a.category, a.notes, a.created_at, a.updated_at,
		       COALESCE(t.name,'') AS tenant_name
		FROM assets a
		LEFT JOIN tenants t ON t.id = a.tenant_id
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY a.name ASC LIMIT 1000`

	rows, err := s.Store.DB.Query(r.Context(), sql, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, tenID, branchID, agentID, tag, name, serial, owner, location, category2, notes, tenName string
		var createdAt, updatedAt time.Time
		if err := rows.Scan(&id, &tenID, &branchID, &agentID, &tag, &name, &serial,
			&owner, &location, &category2, &notes, &createdAt, &updatedAt, &tenName); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "branch_id": branchID, "agent_id": agentID,
			"tag": tag, "name": name, "serial": serial, "owner": owner,
			"location": location, "category": category2, "notes": notes,
			"created_at": createdAt, "updated_at": updatedAt, "tenant_name": tenName,
		})
	}
	writeJSON(w, 200, map[string]any{"assets": nz(list)})
}

// handleAssetGet returns a single asset by id.
func (s *Server) handleAssetGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	tid, _ := requestScope(r)

	var assetID, tenID, branchID, agentID, tag, name, serial, owner, location, category, notes, typeID string
	var attrsRaw []byte
	var createdAt, updatedAt time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), COALESCE(branch_id::text,''),
		       COALESCE(agent_id::text,''), tag, name, serial, owner,
		       location, category, notes, created_at, updated_at,
		       COALESCE(type_id::text,''), COALESCE(attributes, '{}'::jsonb)
		FROM assets
		WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
		id, tid,
	).Scan(&assetID, &tenID, &branchID, &agentID, &tag, &name, &serial, &owner,
		&location, &category, &notes, &createdAt, &updatedAt, &typeID, &attrsRaw)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	var attrs map[string]any
	if len(attrsRaw) == 0 || json.Unmarshal(attrsRaw, &attrs) != nil || attrs == nil {
		attrs = map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"id": assetID, "tenant_id": tenID, "branch_id": branchID, "agent_id": agentID,
		"tag": tag, "name": name, "serial": serial, "owner": owner,
		"location": location, "category": category, "notes": notes,
		"type_id": typeID, "attributes": attrs,
		"created_at": createdAt, "updated_at": updatedAt,
	})
}

// handleAssetCreate registers a new asset in the inventory.
func (s *Server) handleAssetCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		BranchID string `json:"branch_id"`
		AgentID  string `json:"agent_id"`
		Tag      string `json:"tag"`
		Name     string `json:"name"`
		Serial   string `json:"serial"`
		Owner    string `json:"owner"`
		Location string `json:"location"`
		Category string `json:"category"`
		Notes    string `json:"notes"`
	}
	if !decode(w, r, &req) {
		return
	}

	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}

	name := cleanText(req.Name, 255)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa zasobu jest wymagana.")
		return
	}

	tag := cleanText(req.Tag, 64)
	serial := cleanText(req.Serial, 128)
	owner := cleanText(req.Owner, 128)
	location := cleanText(req.Location, 200)
	category := cleanText(req.Category, 80)
	notes := trunc(strings.TrimSpace(req.Notes), 2000)
	branchID := strings.TrimSpace(req.BranchID)
	agentID := strings.TrimSpace(req.AgentID)

	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenPtr, branchPtr, agentPtr *string
		if tid != "" {
			tenPtr = &tid
		}
		if branchID != "" && reUUID.MatchString(branchID) {
			branchPtr = &branchID
		}
		if agentID != "" && reUUID.MatchString(agentID) {
			agentPtr = &agentID
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO assets (tenant_id, branch_id, agent_id, tag, name, serial, owner, location, category, notes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id::text`,
			tenPtr, branchPtr, agentPtr, tag, name, serial, owner, location, category, notes,
		).Scan(&id)
		return audit.Entry{
			Action: "assets.create", ObjectType: "asset", ObjectID: id,
			Details: map[string]any{"name": name, "category": category, "tenant_id": tid},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// ---------- Software patterns ----------

// handleSoftwarePatternList returns software patterns scoped to the tenant.
// These are used for license compliance matching (registry product names → license seats).
func (s *Server) handleSoftwarePatternList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, publisher_regex,
		       product_regex, category, COALESCE(license_id::text,''), created_at
		FROM software_patterns
		WHERE tenant_id IS NULL OR ($1<>'' AND tenant_id=$1::uuid)
		ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, tenID, name, pubRe, prodRe, cat, licID string
		var createdAt time.Time
		if err := rows.Scan(&id, &tenID, &name, &pubRe, &prodRe, &cat, &licID, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "name": name,
			"publisher_regex": pubRe, "product_regex": prodRe,
			"category": cat, "license_id": licID, "created_at": createdAt,
		})
	}
	writeJSON(w, 200, map[string]any{"patterns": nz(list)})
}

// handleSoftwarePatternCreate inserts a tenant-scoped software match pattern.
func (s *Server) handleSoftwarePatternCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		Name           string `json:"name"`
		Pattern        string `json:"pattern"`
		ProductPattern string `json:"product_pattern"`
		ProductRegex   string `json:"product_regex"`
		PublisherRegex string `json:"publisher_regex"`
		Category       string `json:"category"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta (tenant).")
		return
	}
	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "name_required", "Nazwa wzorca jest wymagana.")
		return
	}
	prodRe := strings.TrimSpace(req.ProductPattern)
	if prodRe == "" {
		prodRe = strings.TrimSpace(req.ProductRegex)
	}
	if prodRe == "" {
		prodRe = strings.TrimSpace(req.Pattern)
	}
	pubRe := cleanText(req.PublisherRegex, 512)
	prodRe = cleanText(prodRe, 512)
	category := cleanText(req.Category, 80)

	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO software_patterns (tenant_id, name, publisher_regex, product_regex, category)
			VALUES ($1::uuid, $2, $3, $4, $5) RETURNING id::text`,
			tid, name, pubRe, prodRe, category,
		).Scan(&id)
		return audit.Entry{
			Action: "assets.software_pattern.create", ObjectType: "software_pattern", ObjectID: id,
			Details: map[string]any{"name": name, "tenant_id": tid},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleSoftwarePatternPatch updates a tenant-owned software pattern (not global catalog rows).
func (s *Server) handleSoftwarePatternPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono wzorca.")
		return
	}
	var req struct {
		Name           *string `json:"name"`
		Pattern        *string `json:"pattern"`
		ProductPattern *string `json:"product_pattern"`
		PublisherRegex *string `json:"publisher_regex"`
		Category       *string `json:"category"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var exists bool
		if err := tx.QueryRow(r.Context(), `
			SELECT EXISTS(
			  SELECT 1 FROM software_patterns
			  WHERE id=$1::uuid AND tenant_id IS NOT NULL
			    AND ($2='' OR tenant_id=$2::uuid)
			)`, id, tid).Scan(&exists); err != nil {
			return audit.Entry{}, err
		}
		if !exists {
			return audit.Entry{}, store_ErrNotFound()
		}
		if req.Name != nil {
			n := cleanText(*req.Name, 120)
			if n == "" {
				return audit.Entry{}, userErr{400, "name_required", "Nazwa wzorca jest wymagana."}
			}
			if _, err := tx.Exec(r.Context(), `UPDATE software_patterns SET name=$2 WHERE id=$1::uuid`, id, n); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.PublisherRegex != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE software_patterns SET publisher_regex=$2 WHERE id=$1::uuid`,
				id, cleanText(*req.PublisherRegex, 512)); err != nil {
				return audit.Entry{}, err
			}
		}
		prod := req.ProductPattern
		if prod == nil {
			prod = req.Pattern
		}
		if prod != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE software_patterns SET product_regex=$2 WHERE id=$1::uuid`,
				id, cleanText(*prod, 512)); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Category != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE software_patterns SET category=$2 WHERE id=$1::uuid`,
				id, cleanText(*req.Category, 80)); err != nil {
				return audit.Entry{}, err
			}
		}
		return audit.Entry{
			Action: "assets.software_pattern.patch", ObjectType: "software_pattern", ObjectID: id,
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleSoftwarePatternDelete removes a tenant-owned software pattern.
func (s *Server) handleSoftwarePatternDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono wzorca.")
		return
	}
	tid, _ := requestScope(r)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM software_patterns
			WHERE id=$1::uuid AND tenant_id IS NOT NULL
			  AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if err == nil && tag.RowsAffected() == 0 {
			err = store_ErrNotFound()
		}
		return audit.Entry{
			Action: "assets.software_pattern.delete", ObjectType: "software_pattern", ObjectID: id,
		}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleAssetsCSVExport downloads tenant-scoped assets as CSV (inventory export).
// Tenant comes from the session or X-ArNet-Tenant / tenant_id query (withTenantOverride).
func (s *Server) handleAssetsCSVExport(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.tag, a.name, a.category, a.serial, a.owner, a.location, COALESCE(t.name,''), a.notes
		FROM assets a LEFT JOIN tenants t ON t.id=a.tenant_id
		WHERE ($1='' OR a.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY a.name LIMIT 5000`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="assets.csv"`)
	_, _ = w.Write([]byte("\xEF\xBB\xBFtag,name,category,serial,owner,location,tenant,notes\n"))
	for rows.Next() {
		var tag, name, cat, serial, owner, loc, ten, notes string
		if rows.Scan(&tag, &name, &cat, &serial, &owner, &loc, &ten, &notes) != nil {
			continue
		}
		line := csvEscape(tag) + "," + csvEscape(name) + "," + csvEscape(cat) + "," + csvEscape(serial) + "," +
			csvEscape(owner) + "," + csvEscape(loc) + "," + csvEscape(ten) + "," + csvEscape(notes) + "\n"
		_, _ = w.Write([]byte(line))
	}
}

// handleAssetsCSVImport upserts assets from CSV body (tag,name,category,serial,owner,location,notes).
func (s *Server) handleAssetsCSVImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		CSV      string `json:"csv"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, ok := requireRequestTenant(w, r, req.TenantID)
	if !ok {
		return
	}
	lines := strings.Split(strings.ReplaceAll(req.CSV, "\r\n", "\n"), "\n")
	imported := 0
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for i, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || i == 0 && strings.HasPrefix(strings.ToLower(line), "tag,") {
				continue
			}
			parts := splitCSVLine(line)
			if len(parts) < 2 {
				continue
			}
			for len(parts) < 7 {
				parts = append(parts, "")
			}
			tag, name, cat, serial, owner, loc, notes := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
			if name == "" {
				continue
			}
			_, e := tx.Exec(r.Context(), `
				INSERT INTO assets (tenant_id, tag, name, category, serial, owner, location, notes)
				VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8)`,
				tid, cleanText(tag, 64), cleanText(name, 255), cleanText(cat, 80),
				cleanText(serial, 128), cleanText(owner, 128), cleanText(loc, 200), trunc(notes, 2000))
			if e != nil {
				return audit.Entry{}, e
			}
			imported++
		}
		return audit.Entry{
			Action: "assets.csv_import", ObjectType: "tenant", ObjectID: tid,
			Details: map[string]any{"imported": imported},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"imported": imported})
}

func csvEscape(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func splitCSVLine(line string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQ {
			if c == '"' {
				if i+1 < len(line) && line[i+1] == '"' {
					cur.WriteByte('"')
					i++
				} else {
					inQ = false
				}
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"':
			inQ = true
		case ',':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}
