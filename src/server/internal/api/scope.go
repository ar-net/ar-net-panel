package api

import (
	"context"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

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

// isClientUser is true for tenant-scoped portal accounts.
func isClientUser(u *store.User) bool {
	return u != nil && auth.IsClientRole(u.Role)
}

// siteVisible reports whether the user may see a network site.
func (s *Server) siteVisible(ctx context.Context, u *store.User, siteID string) (bool, error) {
	tid, bid := tenantScope(u)
	if tid == "" {
		return true, nil
	}
	var ok bool
	err := s.Store.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM network_sites
		WHERE id=$1::uuid AND tenant_id=$2::uuid AND ($3 = '' OR branch_id=$3::uuid))`, siteID, tid, bid).Scan(&ok)
	return ok, err
}
