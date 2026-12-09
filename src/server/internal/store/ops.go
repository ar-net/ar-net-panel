package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// CompareVersions compares dotted numeric versions (semver core; pre-release ignored).
func CompareVersions(a, b string) int {
	pa, pb := splitVer(a), splitVer(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitVer(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out [3]int
	if v == "" {
		out[0] = -1
		return out
	}
	for i, p := range strings.SplitN(v, ".", 3) {
		n, _ := strconv.Atoi(p)
		out[i] = n
	}
	return out
}

// Tenant row.
type Tenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// ListTenants returns tenants.
func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.DB.Query(ctx, `SELECT id::text, name, slug FROM tenants ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Tenant, error) {
		var t Tenant
		return t, r.Scan(&t.ID, &t.Name, &t.Slug)
	})
}

// AgentRow for the agents list.
type AgentRow struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"tenant_id"`
	BranchID      string     `json:"branch_id,omitempty"`
	Client        string     `json:"client"`
	Branch        string     `json:"branch,omitempty"`
	Hostname      string     `json:"hostname"`
	OS            string     `json:"os"`
	AgentVersion  string     `json:"agent_version"`
	Status        string     `json:"status"`
	EnrolledAt    *time.Time `json:"enrolled_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	Online        bool       `json:"online"`
	LastHeartbeat *time.Time `json:"last_heartbeat"`
	LastIP        string     `json:"last_ip"`
	CertNotAfter  *time.Time `json:"cert_not_after"`
	MissingKB     int        `json:"missing_kb"`
	MinVersion    string     `json:"min_version"`
	Outdated      bool       `json:"outdated"`
	// OTA status (variant B): current | outdated | updating | failed
	UpdateStatus  string `json:"update_status"`
	TargetVersion string `json:"target_version,omitempty"`
	UpdateError   string `json:"update_error,omitempty"`
	// Raw self_update command fields from JOIN (not exported as primary API; filled before Derive).
	SelfUpdateActiveStatus string `json:"-"`
	SelfUpdateLastStatus   string `json:"-"`
	SelfUpdateTarget       string `json:"-"`
	SelfUpdateLogTail      string `json:"-"`
}

// ListAgentsOpts controls ListAgents filtering.
type ListAgentsOpts struct {
	// IncludeSuperseded keeps revoked stubs that have a live duplicate
	// (same tenant + machine_guid or hostname). Default false soft-hides them
	// so Agenci/Computers stay clean after OTA re-enrollment.
	IncludeSuperseded bool
}

// ListAgents returns agents with derived fields, optionally scoped to tenant/branch.
// Superseded revoked stubs are soft-hidden by default.
func (s *Store) ListAgents(ctx context.Context, tenantID, branchID string) ([]AgentRow, error) {
	return s.ListAgentsOpts(ctx, tenantID, branchID, ListAgentsOpts{})
}

// ListAgentsOpts returns agents with the given list options.
func (s *Store) ListAgentsOpts(ctx context.Context, tenantID, branchID string, opts ListAgentsOpts) ([]AgentRow, error) {
	// Aggregate missing patches once (LEFT JOIN) instead of a correlated subquery per agent.
	// Active + latest self_update via LATERAL for OTA status (variant B).
	q := `SELECT g.id::text, COALESCE(g.tenant_id::text,''), COALESCE(g.branch_id::text,''), COALESCE(t.name,'—'), COALESCE(b.name,''),
		g.hostname, g.os_version, g.agent_version, g.status::text, g.enrolled_at, g.revoked_at,
		COALESCE(g.status='active' AND g.last_heartbeat_at > now() - interval '3 minutes', false), g.last_heartbeat_at, COALESCE(host(g.last_ip),''), g.cert_not_after,
		COALESCE(ps.missing_kb, 0), COALESCE(pol.min_agent_version,'0.0.0'),
		COALESCE(su_active.status,''), COALESCE(su_last.status,''),
		COALESCE(NULLIF(su_active.target_version,''), NULLIF(su_last.target_version,''), ''),
		COALESCE(su_last.log_tail,'')
		FROM agents g
		LEFT JOIN tenants t ON t.id=g.tenant_id
		LEFT JOIN branches b ON b.id=g.branch_id
		LEFT JOIN tenant_agent_policy pol ON pol.tenant_id=g.tenant_id
		LEFT JOIN (
			SELECT agent_id, count(*)::int AS missing_kb
			FROM patch_status WHERE NOT installed
			GROUP BY agent_id
		) ps ON ps.agent_id = g.id
		LEFT JOIN LATERAL (
			SELECT c.status::text AS status, COALESCE(c.payload->>'target_version','') AS target_version
			FROM commands c
			WHERE c.agent_id = g.id AND c.type = 'self_update'
			  AND c.status IN ('queued','delivered','running')
			ORDER BY c.created_at DESC
			LIMIT 1
		) su_active ON true
		LEFT JOIN LATERAL (
			SELECT c.status::text AS status,
				COALESCE(c.payload->>'target_version','') AS target_version,
				COALESCE(c.result->>'log_tail','') AS log_tail
			FROM commands c
			WHERE c.agent_id = g.id AND c.type = 'self_update'
			ORDER BY c.created_at DESC
			LIMIT 1
		) su_last ON true
		WHERE true`
	var args []any
	if tenantID != "" {
		args = append(args, tenantID)
		q += fmt.Sprintf(` AND g.tenant_id=$%d::uuid`, len(args))
	}
	if branchID != "" {
		args = append(args, branchID)
		q += fmt.Sprintf(` AND g.branch_id=$%d::uuid`, len(args))
	}
	if !opts.IncludeSuperseded {
		// Hide revoked stubs superseded by a live agent on the same machine or hostname.
		q += ` AND NOT (
			g.status = 'revoked'
			AND EXISTS (
				SELECT 1 FROM agents live
				WHERE live.tenant_id IS NOT DISTINCT FROM g.tenant_id
				  AND live.status <> 'revoked'
				  AND live.enrolled_at IS NOT NULL
				  AND live.id <> g.id
				  AND (
					(NULLIF(g.machine_guid,'') IS NOT NULL AND live.machine_guid = g.machine_guid)
					OR lower(live.hostname) = lower(g.hostname)
				  )
			)
		)`
	}
	q += ` ORDER BY t.name, b.name, g.hostname`
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (AgentRow, error) {
		var a AgentRow
		return a, r.Scan(&a.ID, &a.TenantID, &a.BranchID, &a.Client, &a.Branch, &a.Hostname, &a.OS, &a.AgentVersion, &a.Status, &a.EnrolledAt, &a.RevokedAt, &a.Online, &a.LastHeartbeat, &a.LastIP, &a.CertNotAfter, &a.MissingKB, &a.MinVersion,
			&a.SelfUpdateActiveStatus, &a.SelfUpdateLastStatus, &a.SelfUpdateTarget, &a.SelfUpdateLogTail)
	})
	if err != nil {
		return nil, err
	}
	latest := ""
	for _, a := range list {
		if CompareVersions(a.AgentVersion, latest) > 0 {
			latest = a.AgentVersion
		}
	}
	if rel, _ := s.LatestRelease(ctx); CompareVersions(rel, latest) > 0 {
		latest = rel
	}
	for i := range list {
		list[i].Outdated = list[i].Status != "revoked" && (CompareVersions(list[i].AgentVersion, latest) < 0 || CompareVersions(list[i].AgentVersion, list[i].MinVersion) < 0)
		DeriveAgentUpdateStatus(&list[i])
	}
	return list, nil
}

// DeriveAgentUpdateStatus sets update_status / target_version / update_error (OTA variant B).
// Call after Outdated is finalized (including package annotation).
func DeriveAgentUpdateStatus(a *AgentRow) {
	if a == nil {
		return
	}
	a.UpdateStatus = ""
	a.TargetVersion = ""
	a.UpdateError = ""
	if a.Status == "revoked" {
		a.UpdateStatus = "current"
		return
	}
	if a.SelfUpdateActiveStatus != "" {
		a.UpdateStatus = "updating"
		a.TargetVersion = a.SelfUpdateTarget
		return
	}
	if a.SelfUpdateLastStatus == "failed" && a.Outdated {
		a.UpdateStatus = "failed"
		a.TargetVersion = a.SelfUpdateTarget
		a.UpdateError = strings.TrimSpace(a.SelfUpdateLogTail)
		return
	}
	if a.Outdated {
		a.UpdateStatus = "outdated"
		a.TargetVersion = a.SelfUpdateTarget
		return
	}
	a.UpdateStatus = "current"
}

// LatestRelease returns the highest published release version.
func (s *Store) LatestRelease(ctx context.Context) (string, error) {
	rows, err := s.DB.Query(ctx, `SELECT version FROM agent_releases WHERE status='published'`)
	if err != nil {
		return "", err
	}
	vs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	best := ""
	for _, v := range vs {
		if CompareVersions(v, best) > 0 {
			best = v
		}
	}
	return best, err
}

// RevokeAgentTx marks an agent revoked, revokes all its certificates and cancels queued
// commands. The agent API checks this on every request, so it is effective immediately.
func RevokeAgentTx(ctx context.Context, tx pgx.Tx, id string, reason string) (string, error) {
	var host string
	err := tx.QueryRow(ctx, `UPDATE agents SET status='revoked', revoked_at=now(), revoke_reason=$2 WHERE id=$1 AND status<>'revoked' RETURNING hostname`, id, reason).Scan(&host)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_certs SET revoked_at=now(), reason='revoked: '||$2 WHERE agent_id=$1 AND revoked_at IS NULL`, id, reason); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE commands SET status='cancelled', finished_at=now() WHERE agent_id=$1 AND status IN ('queued','delivered','running')`, id); err != nil {
		return "", err
	}
	return host, nil
}

// ErrAgentNotDeletable is returned when the agent is not in revoked status.
var ErrAgentNotDeletable = errors.New("agent not deletable")

// DeleteRevokedAgentTx permanently removes a revoked agent (enrolled or not) and
// clears FKs that lack ON DELETE CASCADE. Active/offline agents must be revoked first.
func DeleteRevokedAgentTx(ctx context.Context, tx pgx.Tx, id string) (hostname string, enrolled bool, err error) {
	var host string
	var enrolledAt *time.Time
	var status string
	err = tx.QueryRow(ctx, `SELECT hostname, enrolled_at, status::text FROM agents WHERE id=$1::uuid FOR UPDATE`, id).
		Scan(&host, &enrolledAt, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, err
	}
	if status != "revoked" {
		return host, enrolledAt != nil, ErrAgentNotDeletable
	}
	if _, err := tx.Exec(ctx, `DELETE FROM security_events WHERE agent_id=$1::uuid`, id); err != nil {
		return "", false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM patch_status WHERE agent_id=$1::uuid`, id); err != nil {
		return "", false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE alerts SET agent_id=NULL WHERE agent_id=$1::uuid`, id); err != nil {
		return "", false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET used_by_agent_id=NULL WHERE used_by_agent_id=$1::uuid`, id); err != nil {
		return "", false, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM agents WHERE id=$1::uuid AND status='revoked'`, id)
	if err != nil {
		return "", false, err
	}
	if tag.RowsAffected() == 0 {
		return "", false, ErrNotFound
	}
	return host, enrolledAt != nil, nil
}

// DeleteUnpairedRevokedAgentTx is kept as an alias for older call sites.
func DeleteUnpairedRevokedAgentTx(ctx context.Context, tx pgx.Tx, id string) (hostname string, enrolled bool, err error) {
	return DeleteRevokedAgentTx(ctx, tx, id)
}

// AgentDetail is the agent view with the latest inventory and certificate history.
type AgentDetail struct {
	ID             string           `json:"id"`
	TenantID       string           `json:"tenant_id,omitempty"`
	BranchID       string           `json:"branch_id,omitempty"`
	Client         string           `json:"client"`
	Branch         string           `json:"branch,omitempty"`
	Hostname       string           `json:"hostname"`
	MachineGUID    string           `json:"machine_guid"`
	OS             string           `json:"os"`
	AgentVersion   string           `json:"agent_version"`
	Status         string           `json:"status"`
	EnrolledAt     *time.Time       `json:"enrolled_at"`
	RevokedAt      *time.Time       `json:"revoked_at"`
	RevokeReason   string           `json:"revoke_reason"`
	LastHeartbeat  *time.Time       `json:"last_heartbeat"`
	LastIP         string           `json:"last_ip"`
	UptimeSec      int64            `json:"uptime_sec"`
	Modules        map[string]any   `json:"modules_status"`
	LiveCpuPct     *float64         `json:"live_cpu_pct,omitempty"`
	LiveMemPct     *float64         `json:"live_mem_pct,omitempty"`
	LiveDiskPct    *float64         `json:"live_disk_pct,omitempty"`
	LiveNetBps     *float64         `json:"live_net_bps,omitempty"`
	LiveMetricsAt  *time.Time       `json:"live_metrics_at,omitempty"`
	Inventory      map[string]any   `json:"inventory"`
	InventoryAt    *time.Time       `json:"inventory_at"`
	Certs          []AgentCert      `json:"certs"`
	Commands       []map[string]any `json:"commands"`
	PendingPatches []Patch          `json:"pending_patches"`
	PendingKBCount int              `json:"pending_kb_count"`
	PrimaryUser    *HostUserRow     `json:"primary_user,omitempty"`
	MinVersion     string           `json:"min_version,omitempty"`
	Outdated       bool             `json:"outdated"`
	UpdateStatus   string           `json:"update_status"`
	TargetVersion  string           `json:"target_version,omitempty"`
	UpdateError    string           `json:"update_error,omitempty"`
}

// AgentCert is one issued client certificate.
type AgentCert struct {
	Serial      string     `json:"serial"`
	Fingerprint string     `json:"fingerprint"`
	NotAfter    time.Time  `json:"not_after"`
	RevokedAt   *time.Time `json:"revoked_at"`
	Superseded  *time.Time `json:"superseded_at"`
	Reason      string     `json:"reason"`
	CreatedAt   time.Time  `json:"created_at"`
}

// GetAgentDetail loads one agent.
func (s *Store) GetAgentDetail(ctx context.Context, id string) (*AgentDetail, error) {
	d := &AgentDetail{}
	err := s.DB.QueryRow(ctx, `SELECT g.id::text, COALESCE(g.tenant_id::text,''), COALESCE(g.branch_id::text,''), COALESCE(t.name,'—'), COALESCE(b.name,''),
		g.hostname, g.machine_guid, g.os_version, g.agent_version, g.status::text, g.enrolled_at, g.revoked_at, g.revoke_reason,
		g.last_heartbeat_at, COALESCE(host(g.last_ip),''), g.uptime_sec, g.modules_status,
		g.live_cpu_pct, g.live_mem_pct, g.live_disk_pct, g.live_net_bps, g.live_metrics_at
		FROM agents g LEFT JOIN tenants t ON t.id=g.tenant_id LEFT JOIN branches b ON b.id=g.branch_id WHERE g.id=$1`, id).
		Scan(&d.ID, &d.TenantID, &d.BranchID, &d.Client, &d.Branch, &d.Hostname, &d.MachineGUID, &d.OS, &d.AgentVersion, &d.Status, &d.EnrolledAt, &d.RevokedAt, &d.RevokeReason, &d.LastHeartbeat, &d.LastIP, &d.UptimeSec, &d.Modules,
			&d.LiveCpuPct, &d.LiveMemPct, &d.LiveDiskPct, &d.LiveNetBps, &d.LiveMetricsAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var at time.Time
	if err := s.DB.QueryRow(ctx, `SELECT data, collected_at FROM agent_inventory WHERE agent_id=$1 ORDER BY collected_at DESC LIMIT 1`, id).Scan(&d.Inventory, &at); err == nil {
		d.InventoryAt = &at
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT serial, fingerprint_sha256, not_after, revoked_at, superseded_at, reason, created_at FROM agent_certs WHERE agent_id=$1 ORDER BY created_at DESC LIMIT 10`, id)
	if err != nil {
		return nil, err
	}
	if d.Certs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AgentCert, error) {
		var c AgentCert
		return c, r.Scan(&c.Serial, &c.Fingerprint, &c.NotAfter, &c.RevokedAt, &c.Superseded, &c.Reason, &c.CreatedAt)
	}); err != nil {
		return nil, err
	}
	rows, err = s.DB.Query(ctx, `
		SELECT id::text, type, status, created_at, finished_at,
			COALESCE(result->>'log_tail',''),
			COALESCE(result->'details'->>'count','')
		FROM commands WHERE agent_id=$1 ORDER BY created_at DESC LIMIT 15`, id)
	if err != nil {
		return nil, err
	}
	d.Commands, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (map[string]any, error) {
		var cid, typ, st, logTail, count string
		var created time.Time
		var fin *time.Time
		err := r.Scan(&cid, &typ, &st, &created, &fin, &logTail, &count)
		m := map[string]any{"id": cid, "type": typ, "status": st, "created_at": created, "finished_at": fin}
		if logTail != "" {
			m["log_tail"] = logTail
		}
		if count != "" {
			m["result_count"] = count
		}
		return m, err
	})
	if err != nil {
		return nil, err
	}
	patches, err := s.ListPatches(ctx, true, "", "", id)
	if err != nil {
		return nil, err
	}
	d.PendingPatches = patches
	d.PendingKBCount = len(patches)
	if d.Inventory != nil {
		users := flattenHostUsers(d.ID, d.Hostname, d.Client, d.Branch, false, d.LastIP, d.InventoryAt, d.Inventory)
		if p := pickPrimaryUser(users); p != nil {
			cp := *p
			d.PrimaryUser = &cp
		}
	}
	if err := s.attachAgentOTAStatus(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

// attachAgentOTAStatus fills outdated + update_status from policy/release + latest self_update.
func (s *Store) attachAgentOTAStatus(ctx context.Context, d *AgentDetail) error {
	if d == nil {
		return nil
	}
	_ = s.DB.QueryRow(ctx, `SELECT COALESCE(pol.min_agent_version,'0.0.0')
		FROM agents g LEFT JOIN tenant_agent_policy pol ON pol.tenant_id=g.tenant_id WHERE g.id=$1::uuid`, d.ID).Scan(&d.MinVersion)
	latest := d.AgentVersion
	if rel, _ := s.LatestRelease(ctx); CompareVersions(rel, latest) > 0 {
		latest = rel
	}
	d.Outdated = d.Status != "revoked" && (CompareVersions(d.AgentVersion, latest) < 0 || CompareVersions(d.AgentVersion, d.MinVersion) < 0)
	row := AgentRow{Status: d.Status, Outdated: d.Outdated}
	err := s.DB.QueryRow(ctx, `
		SELECT COALESCE(su_active.status,''), COALESCE(su_last.status,''),
			COALESCE(NULLIF(su_active.target_version,''), NULLIF(su_last.target_version,''), ''),
			COALESCE(su_last.log_tail,'')
		FROM (SELECT $1::uuid AS id) g
		LEFT JOIN LATERAL (
			SELECT c.status::text AS status, COALESCE(c.payload->>'target_version','') AS target_version
			FROM commands c
			WHERE c.agent_id = g.id AND c.type = 'self_update'
			  AND c.status IN ('queued','delivered','running')
			ORDER BY c.created_at DESC LIMIT 1
		) su_active ON true
		LEFT JOIN LATERAL (
			SELECT c.status::text AS status,
				COALESCE(c.payload->>'target_version','') AS target_version,
				COALESCE(c.result->>'log_tail','') AS log_tail
			FROM commands c
			WHERE c.agent_id = g.id AND c.type = 'self_update'
			ORDER BY c.created_at DESC LIMIT 1
		) su_last ON true`, d.ID).Scan(&row.SelfUpdateActiveStatus, &row.SelfUpdateLastStatus, &row.SelfUpdateTarget, &row.SelfUpdateLogTail)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	DeriveAgentUpdateStatus(&row)
	d.UpdateStatus = row.UpdateStatus
	d.TargetVersion = row.TargetVersion
	d.UpdateError = row.UpdateError
	return nil
}

// EnrollmentToken row (hash only — plaintext never stored after create).
type EnrollmentToken struct {
	ID             string     `json:"id"`
	Tenant         string     `json:"tenant"`
	Description    string     `json:"description"`
	ExpiresAt      time.Time  `json:"expires_at"`
	UsedAt         *time.Time `json:"used_at"`
	UsedByAgentID  string     `json:"used_by_agent_id,omitempty"`
	UsedByHostname string     `json:"used_by_hostname,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
}

// ListEnrollmentTokens returns recent tokens with used-by agent info when available.
func (s *Store) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentToken, error) {
	rows, err := s.DB.Query(ctx, `SELECT e.id::text, t.name, e.description, e.expires_at, e.used_at, e.revoked_at,
		COALESCE(u.email,'system'), e.created_at,
		COALESCE(e.used_by_agent_id::text,''), COALESCE(a.hostname,'')
		FROM enrollment_tokens e
		JOIN tenants t ON t.id=e.tenant_id
		LEFT JOIN users u ON u.id=e.created_by
		LEFT JOIN agents a ON a.id=e.used_by_agent_id
		ORDER BY e.created_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EnrollmentToken, error) {
		var e EnrollmentToken
		return e, r.Scan(&e.ID, &e.Tenant, &e.Description, &e.ExpiresAt, &e.UsedAt, &e.RevokedAt, &e.CreatedBy, &e.CreatedAt, &e.UsedByAgentID, &e.UsedByHostname)
	})
}

// SecurityEvent row.
type SecurityEvent struct {
	ID          string    `json:"id"`
	Host        string    `json:"host"`
	Client      string    `json:"client"`
	EventID     int       `json:"event_id"`
	TimeCreated time.Time `json:"time_created"`
	Account     string    `json:"account"`
	SourceIP    string    `json:"source_ip"`
	LogonType   *int      `json:"logon_type"`
	Severity    string    `json:"severity"`
}

// EventFilter for ListSecurityEvents.
type EventFilter struct {
	EventID  int
	Host     string
	Since    time.Time
	Limit    int
	TenantID string
	BranchID string
}

// ListSecurityEvents queries events (parametrized).
func (s *Store) ListSecurityEvents(ctx context.Context, f EventFilter) ([]SecurityEvent, int, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 200
	}
	where := `e.time_created >= $1 AND ($2 = 0 OR e.event_id = $2) AND ($3 = '' OR g.hostname ILIKE '%' || $3 || '%')
		AND ($4 = '' OR g.tenant_id = $4::uuid) AND ($5 = '' OR g.branch_id = $5::uuid)`
	var total int
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM security_events e JOIN agents g ON g.id=e.agent_id WHERE `+where,
		f.Since, f.EventID, f.Host, f.TenantID, f.BranchID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.DB.Query(ctx, `SELECT e.id::text, g.hostname, COALESCE(t.name,'—'), e.event_id, e.time_created, e.account, COALESCE(host(e.source_ip),''), e.logon_type, e.severity
		FROM security_events e JOIN agents g ON g.id=e.agent_id LEFT JOIN tenants t ON t.id=g.tenant_id WHERE `+where+` ORDER BY e.time_created DESC LIMIT $6`,
		f.Since, f.EventID, f.Host, f.TenantID, f.BranchID, f.Limit)
	if err != nil {
		return nil, 0, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecurityEvent, error) {
		var e SecurityEvent
		return e, r.Scan(&e.ID, &e.Host, &e.Client, &e.EventID, &e.TimeCreated, &e.Account, &e.SourceIP, &e.LogonType, &e.Severity)
	})
	return list, total, err
}

// EventStat aggregates counts per event id.
type EventStat struct {
	EventID int `json:"event_id"`
	Count   int `json:"count"`
}

// EventStats returns counts per event id since t.
func (s *Store) EventStats(ctx context.Context, since time.Time, tenantID, branchID string) ([]EventStat, error) {
	rows, err := s.DB.Query(ctx, `SELECT e.event_id, count(*) FROM security_events e JOIN agents g ON g.id=e.agent_id
		WHERE e.time_created >= $1 AND ($2 = '' OR g.tenant_id = $2::uuid) AND ($3 = '' OR g.branch_id = $3::uuid)
		GROUP BY e.event_id ORDER BY e.event_id`, since, tenantID, branchID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EventStat, error) {
		var e EventStat
		return e, r.Scan(&e.EventID, &e.Count)
	})
}

// TopSource is a top failed-logon source IP.
type TopSource struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

// TopFailedSources returns most frequent 4625 sources.
func (s *Store) TopFailedSources(ctx context.Context, since time.Time, tenantID, branchID string) ([]TopSource, error) {
	rows, err := s.DB.Query(ctx, `SELECT host(e.source_ip), count(*) FROM security_events e JOIN agents g ON g.id=e.agent_id
		WHERE e.event_id=4625 AND e.source_ip IS NOT NULL AND e.time_created >= $1
		AND ($2 = '' OR g.tenant_id = $2::uuid) AND ($3 = '' OR g.branch_id = $3::uuid)
		GROUP BY e.source_ip ORDER BY count(*) DESC LIMIT 6`, since, tenantID, branchID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (TopSource, error) {
		var t TopSource
		return t, r.Scan(&t.IP, &t.Count)
	})
}

// Alert row.
type Alert struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Severity  string     `json:"severity"`
	Title     string     `json:"title"`
	Host      string     `json:"host"`
	Status    string     `json:"status"`
	AckBy     string     `json:"ack_by"`
	CreatedAt time.Time  `json:"created_at"`
	ClosedAt  *time.Time `json:"closed_at"`
}

// ListAlerts lists alerts by status ("" = all non-closed, "all"), optionally tenant-scoped.
func (s *Store) ListAlerts(ctx context.Context, status, tenantID, branchID string) ([]Alert, error) {
	cond := `a.status <> 'closed'`
	switch status {
	case "all":
		cond = `true`
	case "open", "ack", "closed":
		cond = `a.status = '` + status + `'`
	}
	q := `SELECT a.id::text, a.kind, a.severity, a.title, COALESCE(g.hostname,'—'), a.status::text, COALESCE(u.email,''), a.created_at, a.closed_at
		FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id LEFT JOIN users u ON u.id=a.ack_by WHERE ` + cond
	var args []any
	if tenantID != "" {
		args = append(args, tenantID)
		q += fmt.Sprintf(` AND a.tenant_id=$%d::uuid`, len(args))
	}
	if branchID != "" {
		args = append(args, branchID)
		q += fmt.Sprintf(` AND g.branch_id=$%d::uuid`, len(args))
	}
	q += ` ORDER BY a.created_at DESC LIMIT 200`
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Alert, error) {
		var a Alert
		return a, r.Scan(&a.ID, &a.Kind, &a.Severity, &a.Title, &a.Host, &a.Status, &a.AckBy, &a.CreatedAt, &a.ClosedAt)
	})
}

// SetAlertStatusTx acks or closes an alert, optionally limited to tenant/branch scope.
func SetAlertStatusTx(ctx context.Context, tx pgx.Tx, id, status, userID, tenantID, branchID string) error {
	q := `UPDATE alerts a SET status=$2::alert_status, ack_by=COALESCE(a.ack_by,$3::uuid),
		closed_at=CASE WHEN $2='closed' THEN now() ELSE a.closed_at END
		WHERE a.id=$1::uuid AND a.status<>'closed'`
	args := []any{id, status, userID}
	if tenantID != "" {
		args = append(args, tenantID)
		q += fmt.Sprintf(` AND a.tenant_id=$%d::uuid`, len(args))
	}
	if branchID != "" {
		args = append(args, branchID)
		q += fmt.Sprintf(` AND EXISTS (SELECT 1 FROM agents g WHERE g.id=a.agent_id AND g.branch_id=$%d::uuid)`, len(args))
	}
	tag, err := tx.Exec(ctx, q, args...)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// BackupJob row.
type BackupJob struct {
	ID            string     `json:"id"`
	ExternalID    string     `json:"external_id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	RPOMinutes    int        `json:"rpo_minutes"`
	LastRunAt     *time.Time `json:"last_run_at"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	LastStatus    string     `json:"last_status"`
	DriftMinutes  int        `json:"drift_minutes"`
	InRPO         bool       `json:"in_rpo"`
}

// ListBackupJobs lists jobs with RPO drift, optionally scoped by tenant.
func (s *Store) ListBackupJobs(ctx context.Context, tenantID string) ([]BackupJob, error) {
	q := `SELECT id::text, external_id, name, type, rpo_minutes, last_run_at, last_success_at, last_status,
		COALESCE(EXTRACT(EPOCH FROM now()-last_success_at)::int/60, 999999), COALESCE(last_success_at > now() - make_interval(mins => rpo_minutes), false)
		FROM backup_jobs WHERE ($1 = '' OR tenant_id = $1::uuid) ORDER BY name`
	rows, err := s.DB.Query(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (BackupJob, error) {
		var j BackupJob
		return j, r.Scan(&j.ID, &j.ExternalID, &j.Name, &j.Type, &j.RPOMinutes, &j.LastRunAt, &j.LastSuccessAt, &j.LastStatus, &j.DriftMinutes, &j.InRPO)
	})
}

// NakivoConn is the connection config (secret never returned).
type NakivoConn struct {
	BaseURL          string     `json:"base_url"`
	Username         string     `json:"username"`
	SecretSet        bool       `json:"secret_set"`
	TLSFingerprint   string     `json:"tls_fingerprint"`
	ProbeAgentID     string     `json:"probe_agent_id,omitempty"`
	ProbeHostname    string     `json:"probe_hostname,omitempty"`
	ProbeOnline      bool       `json:"probe_online,omitempty"`
	ProbeAgentRole   string     `json:"probe_agent_role,omitempty"`
	LastPollAt       *time.Time `json:"last_poll_at"`
	LastError        string     `json:"last_error"`
	UpdatedAt        *time.Time `json:"updated_at"`
	PendingCommandID string     `json:"pending_command_id,omitempty"`
}

// ResolveNakivoTenant returns tenant UUID: explicit id, else slug 'default'.
func (s *Store) ResolveNakivoTenant(ctx context.Context, tenantID string) (string, error) {
	if tenantID != "" {
		var id string
		err := s.DB.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1::uuid`, tenantID).Scan(&id)
		return id, err
	}
	var id string
	err := s.DB.QueryRow(ctx, `SELECT id::text FROM tenants WHERE slug='default'`).Scan(&id)
	return id, err
}

// GetNakivo returns connection for tenant (empty = default slug) or nil.
func (s *Store) GetNakivo(ctx context.Context, tenantID string) (*NakivoConn, error) {
	tid, err := s.ResolveNakivoTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var c NakivoConn
	var probeID, probeHost, probeRole *string
	var probeOnline bool
	err = s.DB.QueryRow(ctx, `
		SELECT nc.base_url, nc.username, nc.secret_enc IS NOT NULL, nc.tls_fingerprint,
			nc.probe_agent_id::text, a.hostname,
			COALESCE(a.status='active' AND a.last_heartbeat_at > now() - interval '3 minutes', false),
			lower(COALESCE(a.modules_status->>'role','')),
			nc.last_poll_at, nc.last_error, nc.updated_at
		FROM nakivo_connections nc
		LEFT JOIN agents a ON a.id = nc.probe_agent_id
		WHERE nc.tenant_id=$1::uuid`, tid).
		Scan(&c.BaseURL, &c.Username, &c.SecretSet, &c.TLSFingerprint,
			&probeID, &probeHost, &probeOnline, &probeRole,
			&c.LastPollAt, &c.LastError, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if probeID != nil {
		c.ProbeAgentID = *probeID
	}
	if probeHost != nil {
		c.ProbeHostname = *probeHost
	}
	c.ProbeOnline = probeOnline
	if probeRole != nil {
		c.ProbeAgentRole = *probeRole
	}
	_ = s.DB.QueryRow(ctx, `
		SELECT c.id::text FROM commands c
		JOIN nakivo_connections nc ON nc.probe_agent_id = c.agent_id
		WHERE nc.tenant_id=$1::uuid AND c.type='nakivo_sync'
		  AND c.status IN ('queued','delivered','running')
		ORDER BY c.created_at DESC LIMIT 1`, tid).Scan(&c.PendingCommandID)
	return &c, nil
}

// UpsertNakivoTx stores connection for tenantID; secretEnc nil keeps the existing secret.
// probeAgent empty clears the binding; probeOmit keeps the existing probe_agent_id.
func UpsertNakivoTx(ctx context.Context, tx pgx.Tx, tenantID, baseURL, user, fp string, secretEnc []byte, by string, probeAgent string, probeOmit bool) error {
	var probe any
	if !probeOmit {
		if strings.TrimSpace(probeAgent) == "" {
			probe = nil
		} else {
			probe = strings.TrimSpace(probeAgent)
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO nakivo_connections (tenant_id, base_url, username, tls_fingerprint, secret_enc, probe_agent_id, updated_by)
		VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid, $7)
		ON CONFLICT (tenant_id) DO UPDATE SET base_url=EXCLUDED.base_url, username=EXCLUDED.username, tls_fingerprint=EXCLUDED.tls_fingerprint,
		secret_enc=COALESCE(EXCLUDED.secret_enc, nakivo_connections.secret_enc),
		probe_agent_id=CASE WHEN $8::boolean THEN nakivo_connections.probe_agent_id ELSE EXCLUDED.probe_agent_id END,
		updated_by=EXCLUDED.updated_by, updated_at=now(),
		last_error=''`, tenantID, baseURL, user, fp, secretEnc, probe, by, probeOmit)
	return err
}

// ListNakivoProbeCandidates returns online agents preferred for LAN Director sync (scan_server first).
func (s *Store) ListNakivoProbeCandidates(ctx context.Context, tenantID string) ([]map[string]any, error) {
	rows, err := s.DB.Query(ctx, `
		SELECT g.id::text, g.hostname, COALESCE(t.name,'—'),
			COALESCE(g.status='active' AND g.last_heartbeat_at > now() - interval '3 minutes', false),
			lower(COALESCE(g.modules_status->>'role','')),
			COALESCE(host(g.last_ip),''), g.agent_version
		FROM agents g
		LEFT JOIN tenants t ON t.id=g.tenant_id
		WHERE g.status <> 'revoked'
		  AND ($1 = '' OR g.tenant_id = $1::uuid)
		ORDER BY
			CASE WHEN lower(COALESCE(g.modules_status->>'role','')) = 'scan_server' THEN 0 ELSE 1 END,
			CASE WHEN g.status='active' AND g.last_heartbeat_at > now() - interval '3 minutes' THEN 0 ELSE 1 END,
			g.hostname
		LIMIT 200`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, host, client, role, ip, ver string
		var online bool
		if err := rows.Scan(&id, &host, &client, &online, &role, &ip, &ver); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"id": id, "hostname": host, "client": client, "online": online,
			"role": role, "last_ip": ip, "agent_version": ver,
			"is_scan_server": role == "scan_server",
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

// Patch row.
type Patch struct {
	AgentID        string    `json:"agent_id"`
	Host           string    `json:"host"`
	Client         string    `json:"client"`
	KB             string    `json:"kb"`
	Title          string    `json:"title"`
	Classification string    `json:"classification"`
	Severity       string    `json:"severity"`
	Installed      bool      `json:"installed"`
	RebootRequired bool      `json:"reboot_required"`
	DetectedAt     time.Time `json:"detected_at"`
}

// ListPatches lists patch status; missingOnly filters not installed.
// agentID, when non-empty, restricts to one host.
func (s *Store) ListPatches(ctx context.Context, missingOnly bool, tenantID, branchID string, agentID ...string) ([]Patch, error) {
	aid := ""
	if len(agentID) > 0 {
		aid = agentID[0]
	}
	rows, err := s.DB.Query(ctx, `SELECT p.agent_id::text, g.hostname, COALESCE(t.name,'—'), p.kb, p.title, p.classification, p.severity, p.installed, p.reboot_required, p.detected_at
		FROM patch_status p JOIN agents g ON g.id=p.agent_id LEFT JOIN tenants t ON t.id=g.tenant_id
		WHERE (NOT $1 OR NOT p.installed) AND ($2 = '' OR g.tenant_id = $2::uuid) AND ($3 = '' OR g.branch_id = $3::uuid)
		  AND ($4 = '' OR p.agent_id = $4::uuid)
		ORDER BY p.severity='Critical' DESC, g.hostname, p.kb LIMIT 1000`, missingOnly, tenantID, branchID, aid)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Patch, error) {
		var p Patch
		return p, r.Scan(&p.AgentID, &p.Host, &p.Client, &p.KB, &p.Title, &p.Classification, &p.Severity, &p.Installed, &p.RebootRequired, &p.DetectedAt)
	})
}

// UpdatePlan row.
type UpdatePlan struct {
	ID          string     `json:"id"`
	Mode        string     `json:"mode"`
	Hosts       []string   `json:"hosts"`
	KBFilter    string     `json:"kb_filter"`
	WindowDate  string     `json:"window_date"`
	WindowStart string     `json:"window_start"`
	WindowEnd   string     `json:"window_end"`
	AllowReboot bool       `json:"allow_reboot"`
	Status      string     `json:"status"`
	RequestedBy string     `json:"requested_by"`
	ConfirmedBy string     `json:"confirmed_by"`
	ConfirmedAt *time.Time `json:"confirmed_at"`
	Note        string     `json:"note"`
	CreatedAt   time.Time  `json:"created_at"`
}

// ListUpdatePlans returns plans, optionally limited to agents of a tenant/branch.
func (s *Store) ListUpdatePlans(ctx context.Context, tenantID, branchID string) ([]UpdatePlan, error) {
	rows, err := s.DB.Query(ctx, `SELECT p.id::text, p.mode, ARRAY(SELECT hostname FROM agents WHERE id = ANY(p.agent_ids) ORDER BY hostname), p.kb_filter,
		to_char(p.window_date,'YYYY-MM-DD'), to_char(p.window_start,'HH24:MI'), to_char(p.window_end,'HH24:MI'), p.allow_reboot, p.status,
		ru.email, COALESCE(cu.email,''), p.confirmed_at, p.note, p.created_at
		FROM update_plans p JOIN users ru ON ru.id=p.requested_by LEFT JOIN users cu ON cu.id=p.confirmed_by
		WHERE ($1 = '' OR EXISTS (
			SELECT 1 FROM agents a WHERE a.id = ANY(p.agent_ids) AND a.tenant_id = $1::uuid
			AND ($2 = '' OR a.branch_id = $2::uuid)
		))
		ORDER BY p.created_at DESC LIMIT 100`, tenantID, branchID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (UpdatePlan, error) {
		var p UpdatePlan
		return p, r.Scan(&p.ID, &p.Mode, &p.Hosts, &p.KBFilter, &p.WindowDate, &p.WindowStart, &p.WindowEnd, &p.AllowReboot, &p.Status, &p.RequestedBy, &p.ConfirmedBy, &p.ConfirmedAt, &p.Note, &p.CreatedAt)
	})
}

// SetAgentBranchTx assigns an agent to a branch within its tenant (empty branchID clears).
func SetAgentBranchTx(ctx context.Context, tx pgx.Tx, agentID, branchID string) (hostname string, err error) {
	var tenantID string
	err = tx.QueryRow(ctx, `SELECT hostname, COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid AND status<>'revoked'`, agentID).
		Scan(&hostname, &tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if tenantID == "" {
		return "", fmt.Errorf("agent has no tenant")
	}
	var bid any
	if branchID != "" {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM branches WHERE id=$1::uuid AND tenant_id=$2::uuid AND enabled)`, branchID, tenantID).Scan(&ok); err != nil {
			return "", err
		}
		if !ok {
			return "", fmt.Errorf("branch does not belong to agent tenant")
		}
		bid = branchID
	}
	_, err = tx.Exec(ctx, `UPDATE agents SET branch_id=$2::uuid WHERE id=$1::uuid`, agentID, bid)
	return hostname, err
}

// RestorePlan row.
type RestorePlan struct {
	ID               string         `json:"id"`
	JobID            string         `json:"job_id"`
	JobName          string         `json:"job_name"`
	RecoveryPointRef string         `json:"recovery_point_ref"`
	Target           map[string]any `json:"target"`
	WindowDate       string         `json:"window_date"`
	WindowStart      string         `json:"window_start"`
	WindowEnd        string         `json:"window_end"`
	Justification    string         `json:"justification"`
	Status           string         `json:"status"`
	RequestedByID    string         `json:"requested_by_id"`
	RequestedBy      string         `json:"requested_by"`
	Approver1ID      string         `json:"approver1_id"`
	Approver1        string         `json:"approver1"`
	Approver2        string         `json:"approver2"`
	RejectedBy       string         `json:"rejected_by"`
	ExternalTaskID   string         `json:"external_task_id"`
	Result           map[string]any `json:"result"`
	CreatedAt        time.Time      `json:"created_at"`
}

// ListRestorePlans returns restore plans, optionally limited to one tenant.
func (s *Store) ListRestorePlans(ctx context.Context, tenantID string) ([]RestorePlan, error) {
	rows, err := s.DB.Query(ctx, `SELECT r.id::text, r.job_id::text, j.name, r.recovery_point_ref, r.target, to_char(r.window_date,'YYYY-MM-DD'),
		to_char(r.window_start,'HH24:MI'), to_char(r.window_end,'HH24:MI'), r.justification, r.status, r.requested_by::text, ru.email,
		COALESCE(r.approved_by_1::text,''), COALESCE(a1.email,''), COALESCE(a2.email,''), COALESCE(rj.email,''),
		COALESCE(r.external_task_id,''), COALESCE(r.result,'{}'::jsonb), r.created_at
		FROM restore_plans r JOIN backup_jobs j ON j.id=r.job_id JOIN users ru ON ru.id=r.requested_by
		LEFT JOIN users a1 ON a1.id=r.approved_by_1 LEFT JOIN users a2 ON a2.id=r.approved_by_2 LEFT JOIN users rj ON rj.id=r.rejected_by
		WHERE ($1 = '' OR j.tenant_id = $1::uuid)
		ORDER BY r.created_at DESC LIMIT 100`, tenantID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RestorePlan, error) {
		var p RestorePlan
		return p, r.Scan(&p.ID, &p.JobID, &p.JobName, &p.RecoveryPointRef, &p.Target, &p.WindowDate, &p.WindowStart, &p.WindowEnd, &p.Justification, &p.Status,
			&p.RequestedByID, &p.RequestedBy, &p.Approver1ID, &p.Approver1, &p.Approver2, &p.RejectedBy,
			&p.ExternalTaskID, &p.Result, &p.CreatedAt)
	})
}

// Release row.
type Release struct {
	ID         string     `json:"id"`
	Version    string     `json:"version"`
	Channel    string     `json:"channel"`
	Status     string     `json:"status"`
	SHA256     string     `json:"sha256"`
	Size       int64      `json:"size"`
	ReleasedAt *time.Time `json:"released_at"`
	Agents     int        `json:"agents"`
}

// ListReleases returns agent releases with agent counts.
func (s *Store) ListReleases(ctx context.Context) ([]Release, error) {
	rows, err := s.DB.Query(ctx, `SELECT r.id::text, r.version, r.channel, r.status, r.sha256, r.size, r.released_at,
		(SELECT count(*) FROM agents g WHERE g.agent_version=r.version AND g.status<>'revoked') FROM agent_releases r ORDER BY r.created_at DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Release, error) {
		var x Release
		return x, r.Scan(&x.ID, &x.Version, &x.Channel, &x.Status, &x.SHA256, &x.Size, &x.ReleasedAt, &x.Agents)
	})
}

// Policy is tenant agent policy.
type Policy struct {
	TenantID        string `json:"tenant_id"`
	Tenant          string `json:"tenant"`
	MinAgentVersion string `json:"min_agent_version"`
	Channel         string `json:"channel"`
	AutoUpdate      bool   `json:"auto_update"`
}

// ListPolicies returns per-tenant policies.
func (s *Store) ListPolicies(ctx context.Context) ([]Policy, error) {
	rows, err := s.DB.Query(ctx, `SELECT t.id::text, t.name, COALESCE(p.min_agent_version,'0.0.0'), COALESCE(p.channel,'stable'), COALESCE(p.auto_update,false)
		FROM tenants t LEFT JOIN tenant_agent_policy p ON p.tenant_id=t.id ORDER BY t.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Policy, error) {
		var p Policy
		return p, r.Scan(&p.TenantID, &p.Tenant, &p.MinAgentVersion, &p.Channel, &p.AutoUpdate)
	})
}
