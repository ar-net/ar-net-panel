package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

type scopeCtxKey int

const tenantOverrideKey scopeCtxKey = 1

// tenantScope returns tenant/branch filters for the current user.
// Empty tenantID means MSP staff (unscoped — all clients).
func tenantScope(u *store.User) (tenantID, branchID string) {
	if u == nil {
		return "", ""
	}
	if auth.IsClientRole(u.Role) || u.TenantID != "" {
		return u.TenantID, u.BranchID
	}
	return "", ""
}

// requireRequestTenant resolves tenant from request scope and an optional body field.
// Mutations that target one client must call this; unscoped MSP staff may pass tenant_id in JSON.
func requireRequestTenant(w http.ResponseWriter, r *http.Request, bodyTenantID string) (string, bool) {
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(bodyTenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return "", false
	}
	return tid, true
}

// requestScope applies MSP context switch via X-ArNet-Tenant when the user is unscoped staff.
func requestScope(r *http.Request) (tenantID, branchID string) {
	tid, bid := tenantScope(current(r).User)
	if tid != "" {
		return tid, bid
	}
	if v, ok := r.Context().Value(tenantOverrideKey).(string); ok && v != "" {
		return v, ""
	}
	return "", ""
}

// withTenantOverride lets MSP operator/admin filter the panel to one client.
func (s *Server) withTenantOverride(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := current(r).User
		if u != nil && !auth.IsClientRole(u.Role) && u.TenantID == "" {
			ht := strings.TrimSpace(r.Header.Get("X-ArNet-Tenant"))
			if ht == "" {
				ht = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
			}
			if ht != "" {
				var ok bool
				_ = s.Store.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1::uuid)`, ht).Scan(&ok)
				if ok {
					r = r.WithContext(context.WithValue(r.Context(), tenantOverrideKey, ht))
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// isClientUser is true for tenant-scoped portal accounts.
func isClientUser(u *store.User) bool {
	return u != nil && auth.IsClientRole(u.Role)
}

// activityAccounts returns Windows SAM accounts to filter SmartTime/Activity for client users.
// Empty slice = no extra account filter (tenant/branch scope only).
func activityAccounts(r *http.Request) []string {
	u := current(r).User
	if u == nil || !auth.IsClientRole(u.Role) {
		return nil
	}
	out := make([]string, 0, len(u.WindowsAccounts))
	for _, a := range u.WindowsAccounts {
		a = strings.TrimSpace(a)
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// sqlAccountMatch is a SQL predicate fragment: account matches any of the given Windows accounts
// (exact or DOMAIN\sam / sam suffix). Placeholder $N is the text[] param.
// Special value "(nieznane)" matches empty / whitespace-only account columns
// (DNS Activity without an interactive Windows session).
func sqlAccountMatch(col string, paramIdx int) string {
	p := strconv.Itoa(paramIdx)
	return `(` + col + ` = ANY($` + p + `::text[])
		OR EXISTS (
			SELECT 1 FROM unnest($` + p + `::text[]) AS wa(a)
			WHERE lower(wa.a) IN ('(nieznane)', 'nieznane')
			  AND NULLIF(trim(` + col + `), '') IS NULL
		)
		OR EXISTS (
			SELECT 1 FROM unnest($` + p + `::text[]) AS wa(a)
			WHERE lower(wa.a) NOT IN ('(nieznane)', 'nieznane')
			  AND (
				lower(` + col + `) = lower(wa.a)
				OR lower(` + col + `) LIKE '%\\' || lower(wa.a)
			  )
		))`
}

// siteVisible reports whether the request may see a network site.
// Unscoped MSP staff see every site; a client context (role or X-ArNet-Tenant) is locked.
func (s *Server) siteVisible(r *http.Request, siteID string) (bool, error) {
	tid, bid := requestScope(r)
	if tid == "" && bid == "" {
		return true, nil
	}
	var ok bool
	err := s.Store.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM network_sites
		WHERE id=$1::uuid AND ($2 = '' OR tenant_id=$2::uuid) AND ($3 = '' OR branch_id=$3::uuid))`, siteID, tid, bid).Scan(&ok)
	return ok, err
}

// requireSite writes 404 when the site is outside the request scope.
func (s *Server) requireSite(w http.ResponseWriter, r *http.Request, siteID string) bool {
	ok, err := s.siteVisible(r, siteID)
	if err != nil {
		s.internalErr(w, r, err)
		return false
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return false
	}
	return true
}

// agentVisible is true when the agent belongs to the request's client context.
// Unscoped staff (no tenant switch) may see every agent.
func (s *Server) agentVisible(r *http.Request, agentID string) (bool, error) {
	tid, bid := requestScope(r)
	if tid == "" && bid == "" {
		return true, nil
	}
	var ok bool
	err := s.Store.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM agents
		WHERE id=$1::uuid AND ($2 = '' OR tenant_id=$2::uuid) AND ($3 = '' OR branch_id=$3::uuid))`,
		agentID, tid, bid).Scan(&ok)
	return ok, err
}

// accountAllowed matches a Windows account exactly or as a SAM suffix (DOMAIN\sam).
func accountAllowed(account string, accts []string) bool {
	a := strings.ToLower(strings.TrimSpace(account))
	if a == "" {
		return false
	}
	for _, w := range accts {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		if a == w || strings.HasSuffix(a, `\`+w) {
			return true
		}
	}
	return false
}

func filterHostUsersByAccounts(rows []store.HostUserRow, accts []string) []store.HostUserRow {
	if len(accts) == 0 {
		return rows
	}
	out := make([]store.HostUserRow, 0, len(rows))
	for _, u := range rows {
		if accountAllowed(u.Account, accts) || accountAllowed(u.Name, accts) {
			out = append(out, u)
		}
	}
	return out
}
