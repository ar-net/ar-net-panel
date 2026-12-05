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
	HasPassword     bool       `json:"has_password"`
	PasswordUpdated *time.Time `json:"password_updated_at,omitempty"`
	IsPrimary       bool       `json:"is_primary"`
	BuiltinAdmin    bool       `json:"builtin_admin,omitempty"` // RID-500 style Administrator
}

// HostUsersView splits inventory accounts into one primary per host (Axence-like) and the rest.
type HostUsersView struct {
	Users     []HostUserRow `json:"users"`
	Primaries []HostUserRow `json:"primaries"`
	Others    []HostUserRow `json:"others"`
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

// ListHostUsersView returns all accounts plus primary/others split for the Users UI.
func (s *Store) ListHostUsersView(ctx context.Context, tenantID, branchID string) (HostUsersView, error) {
	rows, err := s.ListHostUsers(ctx, tenantID, branchID)
	if err != nil {
		return HostUsersView{}, err
	}
	return SplitHostUsers(rows), nil
}

// SplitHostUsers marks one primary account per agent and partitions the list.
func SplitHostUsers(rows []HostUserRow) HostUsersView {
	byHost := map[string][]int{}
	for i := range rows {
		byHost[rows[i].AgentID] = append(byHost[rows[i].AgentID], i)
	}
	for _, idxs := range byHost {
		var cand []HostUserRow
		for _, i := range idxs {
			cand = append(cand, rows[i])
		}
		if p := pickPrimaryUser(cand); p != nil {
			for _, i := range idxs {
				if strings.EqualFold(rows[i].Account, p.Account) && rows[i].Kind == p.Kind {
					rows[i].IsPrimary = true
					break
				}
			}
		}
	}
	var primaries, others []HostUserRow
	for _, u := range rows {
		if u.IsPrimary {
			primaries = append(primaries, u)
		} else if u.Kind != "group" {
			others = append(others, u)
		}
	}
	if primaries == nil {
		primaries = []HostUserRow{}
	}
	if others == nil {
		others = []HostUserRow{}
	}
	return HostUsersView{Users: rows, Primaries: primaries, Others: others}
}

func pickPrimaryUser(users []HostUserRow) *HostUserRow {
	if len(users) == 0 {
		return nil
	}
	isSystem := func(u HostUserRow) bool {
		n := strings.ToUpper(u.Name)
		if n == "" {
			n = strings.ToUpper(u.Account)
		}
		return strings.Contains(n, "SYSTEM") || strings.HasSuffix(n, "\\SYSTEM") || n == "LOCAL SERVICE" || n == "NETWORK SERVICE"
	}
	isBuiltinSkip := func(u HostUserRow) bool {
		n := strings.ToLower(u.Name)
		if n == "" {
			parts := strings.Split(u.Account, "\\")
			n = strings.ToLower(parts[len(parts)-1])
		}
		switch n {
		case "guest", "defaultaccount", "wdagutilityaccount", "defaultuser0":
			return true
		}
		return false
	}
	isDisabled := func(u HostUserRow) bool {
		return u.Disabled != nil && *u.Disabled
	}
	isLocked := func(u HostUserRow) bool {
		return u.Locked != nil && *u.Locked
	}
	interactive := func(u HostUserRow) bool {
		if !u.LoggedOn || isSystem(u) {
			return false
		}
		st := strings.ToLower(u.SessionState)
		return st == "" || strings.Contains(st, "active") || strings.Contains(st, "console") || st == "connected"
	}

	// 1) Interactive logged-on session (not SYSTEM).
	for i := range users {
		u := &users[i]
		if interactive(*u) && !isBuiltinSkip(*u) {
			return u
		}
	}
	// 2) Active non-builtin local/session users; prefer non-Administrator.
	var active, admins []int
	for i := range users {
		u := users[i]
		if u.Kind == "group" || isSystem(u) || isBuiltinSkip(u) || isDisabled(u) || isLocked(u) {
			continue
		}
		if u.Kind == "local" || u.Kind == "admin_user" || u.Kind == "session" {
			n := strings.ToLower(u.Name)
			if n == "" {
				parts := strings.Split(u.Account, "\\")
				n = strings.ToLower(parts[len(parts)-1])
			}
			if n == "administrator" || u.BuiltinAdmin {
				admins = append(admins, i)
			} else {
				active = append(active, i)
			}
		}
	}
	if len(active) > 0 {
		return &users[active[0]]
	}
	if len(admins) > 0 {
		return &users[admins[0]]
	}
	// 3) Fallback: first local/session account.
	for i := range users {
		u := users[i]
		if u.Kind == "group" || isSystem(u) || isBuiltinSkip(u) {
			continue
		}
		return &users[i]
	}
	return nil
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
		builtin := false
		if b, ok := raw["builtin_admin"].(bool); ok {
			builtin = b
		}
		add(HostUserRow{
			Account: acct, Name: name, Domain: domain, Kind: "local",
			IsAdmin: adminKeys[strings.ToLower(acct)], Disabled: disabled, Locked: locked,
			LoggedOn: on, SessionState: st, BuiltinAdmin: builtin,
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
		builtin := false
		if b, ok := raw["builtin_admin"].(bool); ok {
			builtin = b
		}
		add(HostUserRow{
			Account: acct, Name: str(raw["name"]), Domain: str(raw["domain"]), Kind: kind,
			IsAdmin: true, Disabled: asBoolPtr(raw["disabled"]),
			LoggedOn: on, SessionState: st, BuiltinAdmin: builtin,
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
