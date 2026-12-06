package api

// handlers_assets.go — IT Asset Registry module: list/create assets, list software_patterns.
// Thin CRUD layer over the `assets` and `software_patterns` tables from migration 00038.

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/jackc/pgx/v5"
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

	var assetID, tenID, branchID, agentID, tag, name, serial, owner, location, category, notes string
	var createdAt, updatedAt time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), COALESCE(branch_id::text,''),
		       COALESCE(agent_id::text,''), tag, name, serial, owner,
		       location, category, notes, created_at, updated_at
		FROM assets
		WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
		id, tid,
	).Scan(&assetID, &tenID, &branchID, &agentID, &tag, &name, &serial, &owner,
		&location, &category, &notes, &createdAt, &updatedAt)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": assetID, "tenant_id": tenID, "branch_id": branchID, "agent_id": agentID,
		"tag": tag, "name": name, "serial": serial, "owner": owner,
		"location": location, "category": category, "notes": notes,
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
		WHERE ($1='' OR tenant_id=$1::uuid)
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
