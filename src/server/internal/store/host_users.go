package store

import (
	"context"
	"fmt"
	"strings"
	"time"

)

// HostUserRow is one Windows account (or session) observed on an agent host — Axence-like Users inventory.
type HostUserRow struct {
	AgentID     string     `json:"agent_id"`
	Hostname    string     `json:"hostname"`
	Client      string     `json:"client"`
	Branch      string     `json:"branch,omitempty"`
	Online      bool       `json:"online"`
	LastIP      string     `json:"last_ip,omitempty"`
	Account     string     `json:"account"`
	Name        string     `json:"name"`
	Domain      string     `json:"domain"`
	Kind        string     `json:"kind"` // local | group | session
	IsAdmin      bool       `json:"is_admin"`
	Disabled     *bool      `json:"disabled,omitempty"`
	Locked       *bool      `json:"locked,omitempty"`
	LoggedOn       bool       `json:"logged_on"`
	SessionState   string     `json:"session_state,omitempty"`
	InventoryAt    *time.Time `json:"inventory_at,omitempty"`
	HasPassword    bool       `json:"has_password"`
	PasswordUpdated *time.Time `json:"password_updated_at,omitempty"`
}

// ListHostUsers flattens latest agent inventory (local_users, local_admins, logged_on) for the Users tab.
func (s *Store) ListHostUsers(ctx context.Context, tenantID, branchID string) ([]HostUserRow, error) {
	q := `SELECT g.id::text, g.hostname, COALESCE(t.name,'—'), COALESCE(b.name,''),
		COALESCE(g.status='active' AND g.last_heartbeat_at > now() - interval '3 minutes', false),
		COALESCE(host(g.last_ip),''), inv.data, inv.collected_at
		FROM agents g
		LEFT JOIN tenants t ON t.id=g.tenant_id
		LEFT JOIN branches b ON b.id=g.branch_id
		LEFT JOIN LATERAL (
			SELECT data, collected_at FROM agent_inventory WHERE agent_id=g.id ORDER BY collected_at DESC LIMIT 1
		) inv ON true
		WHERE g.status <> 'revoked'`
	var args []any
	if tenantID != "" {
		args = append(args, tenantID)
		q += fmt.Sprintf(` AND g.tenant_id=$%d::uuid`, len(args))
	}
	if branchID != "" {
		args = append(args, branchID)
		q += fmt.Sprintf(` AND g.branch_id=$%d::uuid`, len(args))
	}
	q += ` ORDER BY t.name, g.hostname`
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HostUserRow
	for rows.Next() {
		var agentID, host, client, branch, lastIP string
		var online bool
		var data map[string]any
		var at *time.Time
		if err := rows.Scan(&agentID, &host, &client, &branch, &online, &lastIP, &data, &at); err != nil {
			return nil, err
		}
		out = append(out, flattenHostUsers(agentID, host, client, branch, online, lastIP, at, data)...)
	}
	return out, rows.Err()
}

func flattenHostUsers(agentID, host, client, branch string, online bool, lastIP string, at *time.Time, data map[string]any) []HostUserRow {
	if data == nil {
		return nil
	}
	adminKeys := map[string]bool{}
	for _, raw := range asMapSlice(data["local_admins"]) {
		if k := accountKey(str(raw["account"]), str(raw["domain"]), str(raw["name"])); k != "" {
			adminKeys[strings.ToLower(k)] = true
		}
		if sid := str(raw["sid"]); sid != "" {
			adminKeys["sid:"+strings.ToLower(sid)] = true
		}
	}
	logged := map[string]string{} // account -> session state
	for _, raw := range asMapSlice(data["logged_on"]) {
		acct := str(raw["account"])
		if acct == "" {
			acct = joinDomainName(str(raw["domain"]), str(raw["name"]))
		}
		if acct == "" {
			continue
		}
		logged[strings.ToLower(acct)] = str(raw["state"])
	}

	seen := map[string]bool{}
	var out []HostUserRow
	add := func(row HostUserRow) {
		key := strings.ToLower(row.Account) + "|" + row.Kind
		if seen[key] {
			return
		}
		seen[key] = true
		row.AgentID = agentID
		row.Hostname = host
		row.Client = client
		row.Branch = branch
		row.Online = online
		row.LastIP = lastIP
		row.InventoryAt = at
		out = append(out, row)
	}

	for _, raw := range asMapSlice(data["local_users"]) {
		acct := str(raw["account"])
		if acct == "" {
			acct = joinDomainName(str(raw["domain"]), str(raw["name"]))
		}
		if acct == "" {
			continue
		}
		name, domain := str(raw["name"]), str(raw["domain"])
		disabled := asBoolPtr(raw["disabled"])
		locked := asBoolPtr(raw["locked"])
		st, on := logged[strings.ToLower(acct)]
		add(HostUserRow{
			Account: acct, Name: name, Domain: domain, Kind: "local",
			IsAdmin: adminKeys[strings.ToLower(acct)], Disabled: disabled, Locked: locked,
			LoggedOn: on, SessionState: st,
		})
	}

	// Admin-group members that are not local users (domain groups / domain users).
	for _, raw := range asMapSlice(data["local_admins"]) {
		acct := str(raw["account"])
		if acct == "" {
			continue
		}
		if seen[strings.ToLower(acct)+"|local"] {
			// already emitted as local user with is_admin
			continue
		}
		kind := str(raw["type"])
		if kind == "" {
			kind = "group"
		}
		if kind == "user" {
			kind = "admin_user"
		}
		st, on := logged[strings.ToLower(acct)]
		add(HostUserRow{
			Account: acct, Name: str(raw["name"]), Domain: str(raw["domain"]), Kind: kind,
			IsAdmin: true, Disabled: asBoolPtr(raw["disabled"]),
			LoggedOn: on, SessionState: st,
		})
	}

	// Sessions without a matching local/admin row (e.g. domain user).
	for _, raw := range asMapSlice(data["logged_on"]) {
		acct := str(raw["account"])
		if acct == "" {
			acct = joinDomainName(str(raw["domain"]), str(raw["name"]))
		}
		if acct == "" {
			continue
		}
		low := strings.ToLower(acct)
		if seen[low+"|local"] || seen[low+"|admin_user"] || seen[low+"|group"] || seen[low+"|session"] {
			continue
		}
		add(HostUserRow{
			Account: acct, Name: str(raw["name"]), Domain: str(raw["domain"]), Kind: "session",
			IsAdmin: adminKeys[low], LoggedOn: true, SessionState: str(raw["state"]),
		})
	}
	return out
}

func asMapSlice(v any) []map[string]any {
	switch arr := v.(type) {
	case []map[string]any:
		return arr
	case []any:
		out := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func str(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

func asBoolPtr(v any) *bool {
	if v == nil {
		return nil
	}
	switch t := v.(type) {
	case bool:
		return &t
	default:
		return nil
	}
}

func joinDomainName(domain, name string) string {
	domain, name = strings.TrimSpace(domain), strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if domain == "" {
		return name
	}
	return domain + "\\" + name
}

func accountKey(account, domain, name string) string {
	if strings.TrimSpace(account) != "" {
		return account
	}
	return joinDomainName(domain, name)
}
