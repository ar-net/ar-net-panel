package store

import (
	"context"
	"fmt"
	"strings"
)

// AgentIDsForADGroup returns active agent IDs where a logged-on session best-effort
// matches a synced AD group member (sam/upn/account string from latest inventory).
func (s *Store) AgentIDsForADGroup(ctx context.Context, tenantID, branchID, adGroupID string) ([]string, error) {
	if tenantID == "" || adGroupID == "" {
		return nil, nil
	}
	memberKeys, err := s.adGroupMemberMatchKeys(ctx, tenantID, adGroupID)
	if err != nil {
		return nil, err
	}
	if len(memberKeys) == 0 {
		return nil, nil
	}

	q := `SELECT g.id::text, inv.data
		FROM agents g
		LEFT JOIN LATERAL (
			SELECT data FROM agent_inventory WHERE agent_id=g.id ORDER BY collected_at DESC LIMIT 1
		) inv ON true
		WHERE g.tenant_id=$1::uuid AND g.status='active'`
	args := []any{tenantID}
	if branchID != "" {
		args = append(args, branchID)
		q += fmt.Sprintf(` AND (g.branch_id IS NULL OR g.branch_id=$%d::uuid)`, len(args))
	}
	q += ` LIMIT 500`
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var agentID string
		var data map[string]any
		if err := rows.Scan(&agentID, &data); err != nil {
			continue
		}
		if inventoryMatchesADKeys(data, memberKeys) {
			out = append(out, agentID)
		}
	}
	return out, nil
}

func (s *Store) adGroupMemberMatchKeys(ctx context.Context, tenantID, adGroupID string) (map[string]struct{}, error) {
	rows, err := s.DB.Query(ctx, `
		SELECT lower(trim(u.sam)), lower(trim(u.upn))
		FROM ad_group_members gm
		JOIN ad_users u ON u.id=gm.user_id
		WHERE gm.group_id=$1::uuid AND u.tenant_id=$2::uuid`, adGroupID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make(map[string]struct{})
	for rows.Next() {
		var sam, upn string
		if rows.Scan(&sam, &upn) != nil {
			continue
		}
		for _, k := range adUserLookupKeys(sam, upn) {
			keys[k] = struct{}{}
		}
	}
	return keys, nil
}

func adUserLookupKeys(sam, upn string) []string {
	seen := make(map[string]struct{})
	add := func(k string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" {
			seen[k] = struct{}{}
		}
	}
	add(sam)
	add(upn)
	if at := strings.Index(upn, "@"); at > 0 {
		user := upn[:at]
		domain := upn[at+1:]
		parts := strings.Split(domain, ".")
		if len(parts) > 0 && user != "" {
			add(parts[0] + `\` + user)
			add(domain + `\` + user)
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return out
}

func inventoryMatchesADKeys(data map[string]any, memberKeys map[string]struct{}) bool {
	if data == nil || len(memberKeys) == 0 {
		return false
	}
	for _, acct := range loggedOnAccountsLower(data) {
		if _, ok := memberKeys[acct]; ok {
			return true
		}
		user := acct
		if i := strings.LastIndex(acct, `\`); i >= 0 {
			user = acct[i+1:]
		}
		for k := range memberKeys {
			if k == user {
				return true
			}
			if ki := strings.LastIndex(k, `\`); ki >= 0 && k[ki+1:] == user {
				return true
			}
		}
	}
	return false
}

func loggedOnAccountsLower(data map[string]any) []string {
	var out []string
	for _, raw := range asMapSlice(data["logged_on"]) {
		acct := str(raw["account"])
		if acct == "" {
			acct = joinDomainName(str(raw["domain"]), str(raw["name"]))
		}
		acct = strings.ToLower(strings.TrimSpace(acct))
		if acct != "" {
			out = append(out, acct)
		}
	}
	return out
}