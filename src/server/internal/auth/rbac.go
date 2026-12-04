package auth

// Role names match the users.role enum.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleReadonly = "readonly"
	RoleClient   = "client" // tenant-scoped read-only portal
)

var roleRank = map[string]int{RoleClient: 1, RoleReadonly: 1, RoleOperator: 2, RoleAdmin: 3}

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
