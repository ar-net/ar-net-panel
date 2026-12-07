package api

// handlers_ad.go — Active Directory integration and DataGuard ACL module.
// Tables: ad_connectors, ad_users, ad_groups, dataguard_acls (migration 00038).
//
// Secret handling: bind_dn password is stored encrypted via secretbox; returned
// as write-only (never echoed back to the client on GET).

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/adldap"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

// ─── AD Connectors ───────────────────────────────────────────────────────────

// handleADConnectorList returns all AD connectors visible in the current scope.
func (s *Server) handleADConnectorList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.id::text, c.tenant_id::text, t.name,
		       c.name, c.host, c.port, c.use_tls, c.bind_dn, c.base_dn,
		       c.enabled, c.last_sync_at, c.last_error, c.created_at
		FROM ad_connectors c
		JOIN tenants t ON t.id=c.tenant_id
		WHERE ($1='' OR c.tenant_id=$1::uuid)
		ORDER BY t.name, c.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, name, host, bindDN, baseDN, lastErr string
		var port int
		var useTLS, enabled bool
		var lastSync *time.Time
		var createdAt time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &name, &host, &port, &useTLS, &bindDN,
			&baseDN, &enabled, &lastSync, &lastErr, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant,
			"name": name, "host": host, "port": port, "use_tls": useTLS,
			"bind_dn": bindDN, "base_dn": baseDN,
			"secret": "●●●●", // write-only — never return the ciphertext
			"enabled": enabled, "last_sync_at": lastSync,
			"last_error": lastErr, "created_at": createdAt,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"connectors": list})
}

// handleADConnectorCreate persists a new AD connector.
// Body: { tenant_id, name, host, port, use_tls, bind_dn, secret, base_dn }
func (s *Server) handleADConnectorCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Name     string `json:"name"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		UseTLS   bool   `json:"use_tls"`
		BindDN   string `json:"bind_dn"`
		Secret   string `json:"secret"` // plaintext; we encrypt and store
		BaseDN   string `json:"base_dn"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	tenantID := req.TenantID
	if tid != "" {
		tenantID = tid
	}
	if tenantID == "" {
		writeErr(w, 400, "tenant_required", "tenant_id jest wymagane.")
		return
	}
	name := cleanText(req.Name, 100)
	if name == "" {
		writeErr(w, 400, "name_required", "name jest wymagane.")
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		writeErr(w, 400, "host_required", "host jest wymagane.")
		return
	}
	port := req.Port
	if port <= 0 {
		port = 636
	}

	// Encrypt the bind secret if supplied.
	var secretEnc []byte
	if req.Secret != "" {
		var err error
		secretEnc, err = s.Box.Seal([]byte(req.Secret), nil)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
	}

	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO ad_connectors (tenant_id, name, host, port, use_tls, bind_dn, secret_enc, base_dn)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text`,
		tenantID, name, host, port, req.UseTLS,
		cleanText(req.BindDN, 300), secretEnc, cleanText(req.BaseDN, 300),
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	s.audit(r, uid, "ad_connector.create", "ad_connector", id, "ok", map[string]any{"name": name, "host": host})
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleADConnectorDelete removes an AD connector and cascades users/groups.
func (s *Server) handleADConnectorDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	ct, err := s.Store.DB.Exec(r.Context(), `
		DELETE FROM ad_connectors WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono konektora AD.")
		return
	}
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	s.audit(r, uid, "ad_connector.delete", "ad_connector", id, "ok", nil)
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// handleADConnectorSync binds to LDAP/LDAPS, searches users and groups under base_dn,
// upserts local cache tables, and updates last_sync_at / last_error on the connector.
func (s *Server) handleADConnectorSync(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)

	row, err := s.loadADConnector(r.Context(), id, tid)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono konektora AD.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	if !row.Enabled {
		writeErr(w, 400, "connector_disabled", "Konektor AD jest wyłączony.")
		return
	}

	pass, err := ldapPasswordFromSecret(s.Box, row.SecretEnc)
	if err != nil {
		s.setADConnectorSyncErr(r.Context(), id, err.Error())
		writeErr(w, 400, "bind_secret", err.Error())
		return
	}

	users, groups, err := adldap.Fetch(adldap.Connector{
		Host:     row.Host,
		Port:     row.Port,
		UseTLS:   row.UseTLS,
		BindDN:   row.BindDN,
		Password: pass,
		BaseDN:   row.BaseDN,
	})
	if err != nil {
		s.setADConnectorSyncErr(r.Context(), id, err.Error())
		writeErr(w, 502, "ldap_sync_failed", err.Error())
		return
	}

	stats, err := s.persistADSync(r.Context(), id, row.TenantID, users, groups)
	if err != nil {
		s.setADConnectorSyncErr(r.Context(), id, err.Error())
		s.internalErr(w, r, err)
		return
	}
	s.setADConnectorSyncOK(r.Context(), id)

	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	s.audit(r, uid, "ad_connector.sync", "ad_connector", id, "ok", map[string]any{
		"users": stats.Users, "groups": stats.Groups, "memberships": stats.Membership,
	})

	writeJSON(w, 200, map[string]any{
		"synced":       true,
		"connector":    row.Name,
		"users":        stats.Users,
		"groups":       stats.Groups,
		"memberships":  stats.Membership,
	})
}

// ─── AD Users & Groups ───────────────────────────────────────────────────────

// handleADUsers returns AD users for the current tenant scope.
func (s *Server) handleADUsers(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT u.id::text, u.connector_id::text, c.name AS connector_name,
		       u.tenant_id::text, u.sam, u.upn, u.display_name, u.dn, u.enabled
		FROM ad_users u
		JOIN ad_connectors c ON c.id=u.connector_id
		WHERE ($1='' OR u.tenant_id=$1::uuid)
		ORDER BY u.display_name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, connID, connName, tenantID, sam, upn, display, dn string
		var enabled bool
		if err := rows.Scan(&id, &connID, &connName, &tenantID, &sam, &upn, &display, &dn, &enabled); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "connector_id": connID, "connector": connName,
			"tenant_id": tenantID, "sam": sam, "upn": upn,
			"display_name": display, "dn": dn, "enabled": enabled,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"users": list})
}

// handleADGroups returns AD groups for the current tenant scope.
func (s *Server) handleADGroups(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT g.id::text, g.connector_id::text, c.name AS connector_name,
		       g.tenant_id::text, g.name, g.dn
		FROM ad_groups g
		JOIN ad_connectors c ON c.id=g.connector_id
		WHERE ($1='' OR g.tenant_id=$1::uuid)
		ORDER BY g.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, connID, connName, tenantID, name, dn string
		if err := rows.Scan(&id, &connID, &connName, &tenantID, &name, &dn); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "connector_id": connID, "connector": connName,
			"tenant_id": tenantID, "name": name, "dn": dn,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"groups": list})
}

// ─── DataGuard ACLs ──────────────────────────────────────────────────────────

// handleDataGuardACLList returns DataGuard ACL entries for the current scope.
func (s *Server) handleDataGuardACLList(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, a.tenant_id::text, t.name,
		       COALESCE(a.branch_id::text,''), COALESCE(b.name,''),
		       a.principal_type, a.principal,
		       a.can_read, a.can_write, a.can_execute, a.scope,
		       COALESCE(a.ad_group_id::text,''), COALESCE(g.name,''),
		       COALESCE(a.apply_on_logon,false),
		       COALESCE(a.agent_id::text,''), COALESCE(ag.hostname,''),
		       COALESCE(a.network_map_id::text,''), COALESCE(m.name,''),
		       COALESCE(a.path_prefix,''), COALESCE(a.deny_paths,'[]'::jsonb),
		       a.created_at
		FROM dataguard_acls a
		JOIN tenants t ON t.id=a.tenant_id
		LEFT JOIN branches b ON b.id=a.branch_id
		LEFT JOIN ad_groups g ON g.id=a.ad_group_id
		LEFT JOIN agents ag ON ag.id=a.agent_id
		LEFT JOIN network_maps m ON m.id=a.network_map_id
		WHERE ($1='' OR a.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY t.name, a.principal`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, branchID, branch, principalType, principal, scope, adGroupID, adGroupName string
		var agentID, agentHost, mapID, mapName, pathPrefix string
		var denyPaths []byte
		var canRead, canWrite, canExec, applyOnLogon bool
		var createdAt time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &branchID, &branch,
			&principalType, &principal, &canRead, &canWrite, &canExec, &scope,
			&adGroupID, &adGroupName, &applyOnLogon, &agentID, &agentHost,
			&mapID, &mapName, &pathPrefix, &denyPaths, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var deny any = []any{}
		_ = json.Unmarshal(denyPaths, &deny)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant,
			"branch_id": branchID, "branch": branch,
			"principal_type": principalType, "principal": principal,
			"can_read": canRead, "can_write": canWrite, "can_execute": canExec,
			"scope": scope, "apply_on_logon": applyOnLogon,
			"ad_group_id": nzEmpty(adGroupID), "ad_group_name": adGroupName,
			"agent_id": nzEmpty(agentID), "agent_hostname": agentHost,
			"network_map_id": nzEmpty(mapID), "network_map_name": mapName,
			"path_prefix": pathPrefix, "deny_paths": deny,
			"created_at": createdAt,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"acls": list})
}

// handleDataGuardACLCreate adds a new DataGuard ACL entry.
// Body: { tenant_id, branch_id, principal_type, principal, ad_group_id, can_read, can_write, can_execute, scope }
func (s *Server) handleDataGuardACLCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID      string `json:"tenant_id"`
		BranchID      string `json:"branch_id"`
		PrincipalType string `json:"principal_type"` // sid|user|group|ad_group
		Principal     string `json:"principal"`
		ADGroupID     string `json:"ad_group_id"`
		AgentID       string   `json:"agent_id"`
		NetworkMapID  string   `json:"network_map_id"`
		PathPrefix    string   `json:"path_prefix"`
		DenyPaths     []string `json:"deny_paths"`
		CanRead       bool     `json:"can_read"`
		CanWrite      bool     `json:"can_write"`
		CanExecute    bool     `json:"can_execute"`
		Scope         string   `json:"scope"` // removable|shares|all
		ApplyOnLogon  bool     `json:"apply_on_logon"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, bid := requestScope(r)
	tenantID := req.TenantID
	if tid != "" {
		tenantID = tid
	}
	if tenantID == "" {
		writeErr(w, 400, "tenant_required", "tenant_id jest wymagane.")
		return
	}
	adGroupID := strings.TrimSpace(req.ADGroupID)
	if adGroupID != "" && !s.validateADGroupTenant(r.Context(), tenantID, adGroupID) {
		writeErr(w, 400, "ad_group_invalid", "Grupa AD nie należy do tego klienta.")
		return
	}
	principal := strings.TrimSpace(req.Principal)
	if adGroupID != "" {
		var gName string
		_ = s.Store.DB.QueryRow(r.Context(), `SELECT name FROM ad_groups WHERE id=$1::uuid`, adGroupID).Scan(&gName)
		if principal == "" {
			principal = gName
		}
		if principal == "" {
			principal = adGroupID
		}
	} else if principal == "" {
		writeErr(w, 400, "principal_required", "principal jest wymagane.")
		return
	}
	branchID := req.BranchID
	if bid != "" {
		branchID = bid
	}
	scope := req.Scope
	if scope == "" {
		scope = "removable"
	}
	principalType := req.PrincipalType
	if adGroupID != "" {
		principalType = "ad_group"
	} else if principalType == "" {
		principalType = "sid"
	}

	agentID := strings.TrimSpace(req.AgentID)
	if agentID != "" && !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_agent", "agent_id nieprawidłowe.")
		return
	}
	mapID := strings.TrimSpace(req.NetworkMapID)
	if mapID != "" && !reUUID.MatchString(mapID) {
		writeErr(w, 400, "bad_map", "network_map_id nieprawidłowe.")
		return
	}
	if req.DenyPaths == nil {
		req.DenyPaths = []string{}
	}
	denyJSON, _ := json.Marshal(req.DenyPaths)
	pathPrefix := cleanText(req.PathPrefix, 260)
	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO dataguard_acls (tenant_id, branch_id, principal_type, principal,
		                            can_read, can_write, can_execute, scope, ad_group_id, apply_on_logon,
		                            agent_id, network_map_id, path_prefix, deny_paths)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, NULLIF($9,'')::uuid, $10,
		        NULLIF($11,'')::uuid, NULLIF($12,'')::uuid, $13, $14::jsonb)
		RETURNING id::text`,
		tenantID, branchID, principalType, principal,
		req.CanRead, req.CanWrite, req.CanExecute, scope, adGroupID, req.ApplyOnLogon,
		agentID, mapID, pathPrefix, denyJSON,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	s.audit(r, uid, "dataguard_acl.create", "dataguard_acl", id, "ok",
		map[string]any{"principal": principal, "scope": scope, "agent_id": agentID})
	queued := s.enqueueDataGuardApply(r, tenantID, branchID, adGroupID, map[string]any{"agent_id": agentID})
	writeJSON(w, 201, map[string]any{"id": id, "commands_queued": queued})
}

// handleDataGuardACLPatch updates flags / AD group link on an existing ACL row.
func (s *Server) handleDataGuardACLPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		CanRead      *bool  `json:"can_read"`
		CanWrite     *bool  `json:"can_write"`
		CanExecute   *bool  `json:"can_execute"`
		Scope        string `json:"scope"`
		ADGroupID    string `json:"ad_group_id"`
		ClearGroup   bool   `json:"clear_ad_group"`
		ApplyOnLogon *bool  `json:"apply_on_logon"`
	}
	if !decode(w, r, &req) {
		return
	}
	var tenantID, branchID, adGroupID string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, COALESCE(branch_id::text,''), COALESCE(ad_group_id::text,'')
		FROM dataguard_acls WHERE id=$1::uuid`, id).Scan(&tenantID, &branchID, &adGroupID)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono wpisu ACL.")
		return
	}
	newGroup := adGroupID
	if req.ClearGroup {
		newGroup = ""
	} else if strings.TrimSpace(req.ADGroupID) != "" {
		newGroup = strings.TrimSpace(req.ADGroupID)
	}
	if newGroup != "" && !s.validateADGroupTenant(r.Context(), tenantID, newGroup) {
		writeErr(w, 400, "ad_group_invalid", "Grupa AD nie należy do tego klienta.")
		return
	}
	scope := req.Scope
	_, err = s.Store.DB.Exec(r.Context(), `
		UPDATE dataguard_acls SET
		  can_read = COALESCE($2, can_read),
		  can_write = COALESCE($3, can_write),
		  can_execute = COALESCE($4, can_execute),
		  scope = CASE WHEN $5 = '' THEN scope ELSE $5 END,
		  ad_group_id = NULLIF($6,'')::uuid,
		  principal_type = CASE WHEN $6 <> '' THEN 'ad_group' ELSE principal_type END,
		  apply_on_logon = COALESCE($7, apply_on_logon)
		WHERE id=$1::uuid`,
		id, req.CanRead, req.CanWrite, req.CanExecute, scope, newGroup, req.ApplyOnLogon)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if newGroup != "" {
		var gName string
		_ = s.Store.DB.QueryRow(r.Context(), `SELECT name FROM ad_groups WHERE id=$1::uuid`, newGroup).Scan(&gName)
		if gName != "" {
			_, _ = s.Store.DB.Exec(r.Context(), `UPDATE dataguard_acls SET principal=$2 WHERE id=$1::uuid`, id, gName)
		}
	}
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	s.audit(r, uid, "dataguard_acl.patch", "dataguard_acl", id, "ok", nil)
	queued := s.enqueueDataGuardApply(r, tenantID, branchID, newGroup, map[string]any{})
	writeJSON(w, 200, map[string]any{"ok": true, "commands_queued": queued})
}

// handleDataGuardACLDelete removes a DataGuard ACL entry.
func (s *Server) handleDataGuardACLDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var tenantID, branchID, adGroupID string
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, COALESCE(branch_id::text,''), COALESCE(ad_group_id::text,'')
		FROM dataguard_acls WHERE id=$1::uuid`, id).
		Scan(&tenantID, &branchID, &adGroupID)
	ct, err := s.Store.DB.Exec(r.Context(), `DELETE FROM dataguard_acls WHERE id=$1::uuid`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono wpisu ACL.")
		return
	}
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	s.audit(r, uid, "dataguard_acl.delete", "dataguard_acl", id, "ok", nil)
	queued := 0
	if tenantID != "" {
		queued = s.enqueueDataGuardApply(r, tenantID, branchID, adGroupID, map[string]any{})
	}
	writeJSON(w, 200, map[string]any{"deleted": id, "commands_queued": queued})
}

func nzEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Ensure unused imports compile; chi is used for URLParam, pgx for ErrNoRows,
// audit for Entry (type-checked by the s.audit call).
var _ = audit.Entry{}
