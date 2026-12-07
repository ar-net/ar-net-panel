package api

// handlers_ad.go — Active Directory integration and DataGuard ACL module.
// Tables: ad_connectors, ad_users, ad_groups, dataguard_acls (migration 00038).
//
// Secret handling: bind_dn password is stored encrypted via secretbox; returned
// as write-only (never echoed back to the client on GET).

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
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
	ct, err := s.Store.DB.Exec(r.Context(), `DELETE FROM ad_connectors WHERE id=$1::uuid`, id)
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

// handleADConnectorSync triggers a stub sync for the given connector.
// In a full implementation this would run LDAP queries; here it inserts a demo
// user/group and updates last_sync_at so the UI shows the connector is live.
func (s *Server) handleADConnectorSync(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")

	// Fetch the connector to get tenant_id.
	var tenantID string
	var connName string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, name FROM ad_connectors WHERE id=$1::uuid`, id).Scan(&tenantID, &connName)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono konektora AD.")
			return
		}
		s.internalErr(w, r, err)
		return
	}

	// Update last_sync_at timestamp.
	_, _ = s.Store.DB.Exec(r.Context(), `
		UPDATE ad_connectors SET last_sync_at=now(), last_error='' WHERE id=$1::uuid`, id)

	// Insert a demo user if none exists for this connector (stub behaviour).
	var userCount int
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT count(*) FROM ad_users WHERE connector_id=$1::uuid`, id).Scan(&userCount)
	if userCount == 0 {
		_, _ = s.Store.DB.Exec(r.Context(), `
			INSERT INTO ad_users (connector_id, tenant_id, object_guid, sam, upn, display_name, dn, enabled)
			VALUES ($1::uuid, $2::uuid, 'demo-guid-0001', 'demo.user', 'demo.user@example.local',
			        'Demo User (AD stub)', 'CN=Demo User,DC=example,DC=local', true)
			ON CONFLICT (connector_id, object_guid) DO NOTHING`, id, tenantID)
		_, _ = s.Store.DB.Exec(r.Context(), `
			INSERT INTO ad_groups (connector_id, tenant_id, object_guid, name, dn)
			VALUES ($1::uuid, $2::uuid, 'demo-grp-0001', 'DomainUsers',
			        'CN=DomainUsers,DC=example,DC=local')
			ON CONFLICT (connector_id, object_guid) DO NOTHING`, id, tenantID)
	}

	writeJSON(w, 200, map[string]any{
		"synced":     true,
		"connector":  connName,
		"note":       "Synchronizacja AD — stub. Wdrożenie pełnego LDAP/LDAPS w kolejnej wersji.",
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
		       a.can_read, a.can_write, a.can_execute, a.scope, a.created_at
		FROM dataguard_acls a
		JOIN tenants t ON t.id=a.tenant_id
		LEFT JOIN branches b ON b.id=a.branch_id
		WHERE ($1='' OR a.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY t.name, a.principal`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, branchID, branch, principalType, principal, scope string
		var canRead, canWrite, canExec bool
		var createdAt time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &branchID, &branch,
			&principalType, &principal, &canRead, &canWrite, &canExec, &scope, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant,
			"branch_id": branchID, "branch": branch,
			"principal_type": principalType, "principal": principal,
			"can_read": canRead, "can_write": canWrite, "can_execute": canExec,
			"scope": scope, "created_at": createdAt,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"acls": list})
}

// handleDataGuardACLCreate adds a new DataGuard ACL entry.
// Body: { tenant_id, branch_id, principal_type, principal, can_read, can_write, can_execute, scope }
func (s *Server) handleDataGuardACLCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID      string `json:"tenant_id"`
		BranchID      string `json:"branch_id"`
		PrincipalType string `json:"principal_type"` // sid|user|group|ad_group
		Principal     string `json:"principal"`
		CanRead       bool   `json:"can_read"`
		CanWrite      bool   `json:"can_write"`
		CanExecute    bool   `json:"can_execute"`
		Scope         string `json:"scope"` // removable|shares|all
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
	principal := strings.TrimSpace(req.Principal)
	if principal == "" {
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
	if principalType == "" {
		principalType = "sid"
	}

	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO dataguard_acls (tenant_id, branch_id, principal_type, principal,
		                            can_read, can_write, can_execute, scope)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8)
		RETURNING id::text`,
		tenantID, branchID, principalType, principal,
		req.CanRead, req.CanWrite, req.CanExecute, scope,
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
		map[string]any{"principal": principal, "scope": scope})
	go s.enqueueApplyDataGuardACLs(context.Background(), tenantID, branchID)
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleDataGuardACLDelete removes a DataGuard ACL entry.
func (s *Server) handleDataGuardACLDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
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
	// Re-push ACLs to all agents after deletion so they drop the removed rule.
	go s.enqueueApplyDataGuardACLsAll(context.Background())
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// enqueueApplyDataGuardACLs dispatches apply_dataguard_acls to agents in a tenant/branch.
// Called after ACL create/delete so agents enforce the latest rule set without waiting.
func (s *Server) enqueueApplyDataGuardACLs(ctx context.Context, tenantID, branchID string) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text FROM agents
		WHERE status='active'
		  AND ($1='' OR tenant_id=$1::uuid)
		  AND ($2='' OR branch_id=$2::uuid)`, tenantID, branchID)
	if err != nil {
		slog.Warn("apply_dataguard_acls: query agents", "err", err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var agentID string
		if err := rows.Scan(&agentID); err != nil {
			continue
		}
		if err := pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
			_, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "apply_dataguard_acls",
				map[string]any{"tenant_id": tenantID, "branch_id": branchID, "source": "acl_change"},
				30*time.Minute, nil, nil)
			return err
		}); err != nil {
			slog.Warn("apply_dataguard_acls: enqueue", "agent", agentID, "err", err)
		}
	}
}

// enqueueApplyDataGuardACLsAll dispatches apply_dataguard_acls to ALL active agents.
func (s *Server) enqueueApplyDataGuardACLsAll(ctx context.Context) {
	s.enqueueApplyDataGuardACLs(ctx, "", "")
}

// Ensure unused imports compile; chi is used for URLParam, pgx for ErrNoRows,
// audit for Entry (type-checked by the s.audit call).
var _ = audit.Entry{}
