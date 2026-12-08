package auth

// Role names match the users.role enum.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleReadonly = "readonly"
	// RoleClient is a tenant-scoped organization admin (operator-equivalent write
	// powers inside their tenant/branch; not MSP global admin).
	RoleClient = "client"
)

// Client ranks with operator so requireRole(operator) and SPA can("operator") work
// for org admins; MSP-only surfaces still require RoleAdmin.
var roleRank = map[string]int{RoleReadonly: 1, RoleClient: 2, RoleOperator: 2, RoleAdmin: 3}

// HasRole reports whether `have` satisfies minimum role `need`. Unknown roles are denied.
func HasRole(have, need string) bool {
	h, ok1 := roleRank[have]
	n, ok2 := roleRank[need]
	return ok1 && ok2 && h >= n
}

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { _, ok := roleRank[r]; return ok }

// IsClientRole is true for tenant-scoped client portal accounts.
func IsClientRole(role string) bool { return role == RoleClient }

// RequiresMFA: TOTP is mandatory for every role in this deployment.
func RequiresMFA(role string) bool { return true }
