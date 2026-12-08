package store

import (
	"context"
	"time"
)

// Overview is the dashboard KPI payload.
type Overview struct {
	Demo            bool           `json:"demo"`
	GeneratedAt     time.Time      `json:"generated_at"`
	Agents          AgentCounts    `json:"agents"`
	FailedLogons24h int            `json:"failed_logons_24h"`
	Backup          BackupSLA      `json:"backup"`
	AgentsOutdated  int            `json:"agents_outdated"`
	PendingPatches  int            `json:"pending_patches"`
	OpenAlerts      int            `json:"open_alerts"`
	Network         NetworkSummary `json:"network"`
	RecentAlerts    []AlertRow     `json:"recent_alerts"`
	Trend           []TrendPoint   `json:"trend"`
	OTA             OTASummary     `json:"ota"`
	Hosts           []AgentRow     `json:"hosts"`
}

// NetworkSummary for the dashboard KPI strip / statusbar.
type NetworkSummary struct {
	Sites      int `json:"sites"`
	Devices    int `json:"devices"`
	Up         int `json:"up"`
	Down       int `json:"down"`
	Warn       int `json:"warn"`
	Alerts     int `json:"alerts"`
	ChecksOk   int `json:"checks_ok"`
	ChecksDown int `json:"checks_down"`
}

// AgentCounts by status.
type AgentCounts struct {
	Total   int `json:"total"`
	Online  int `json:"online"`
	Offline int `json:"offline"`
	Pending int `json:"pending"`
	Revoked int `json:"revoked"`
}

// BackupSLA = jobs within RPO.
type BackupSLA struct {
	Total int     `json:"total"`
	InRPO int     `json:"in_rpo"`
	Pct   float64 `json:"pct"`
}

// AlertRow for recent alerts list.
type AlertRow struct {
	ID        string    `json:"id"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Host      string    `json:"host"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// TrendPoint per day.
type TrendPoint struct {
	Day          string `json:"day"`
	FailedLogons int    `json:"failed_logons"`
	Alerts       int    `json:"alerts"`
}

// OTASummary of agent versions.
type OTASummary struct {
	LatestVersion string `json:"latest_version"`
	UpToDate      int    `json:"up_to_date"`
	Outdated      int    `json:"outdated"`
	InProgress    int    `json:"in_progress"`
	Failed        int    `json:"failed"`
}

// RealOverview computes KPIs from the database, optionally scoped to tenant/branch.
func (s *Store) RealOverview(ctx context.Context, tenantID, branchID string) (*Overview, error) {
	o := &Overview{GeneratedAt: time.Now().UTC(), RecentAlerts: []AlertRow{}, Trend: []TrendPoint{}, Hosts: []AgentRow{}}
	agentWhere := `($1 = '' OR tenant_id = $1::uuid) AND ($2 = '' OR branch_id = $2::uuid)`
	err := s.DB.QueryRow(ctx, `SELECT
		count(*),
		count(*) FILTER (WHERE status='active' AND last_heartbeat_at > now() - interval '3 minutes'),
		count(*) FILTER (WHERE status='offline' OR (status='active' AND (last_heartbeat_at IS NULL OR last_heartbeat_at <= now() - interval '3 minutes'))),
		count(*) FILTER (WHERE status='pending'),
		count(*) FILTER (WHERE status='revoked')
		FROM agents WHERE `+agentWhere, tenantID, branchID).
		Scan(&o.Agents.Total, &o.Agents.Online, &o.Agents.Offline, &o.Agents.Pending, &o.Agents.Revoked)
	if err != nil {
		return nil, err
	}
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM security_events e JOIN agents g ON g.id=e.agent_id
		WHERE e.event_id=4625 AND e.time_created > now() - interval '24 hours'
		AND ($1 = '' OR g.tenant_id = $1::uuid) AND ($2 = '' OR g.branch_id = $2::uuid)`, tenantID, branchID).
		Scan(&o.FailedLogons24h); err != nil {
		return nil, err
	}
	if err := s.DB.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE last_success_at > now() - make_interval(mins => rpo_minutes))
		FROM backup_jobs WHERE ($1 = '' OR tenant_id = $1::uuid)`, tenantID).Scan(&o.Backup.Total, &o.Backup.InRPO); err != nil {
		return nil, err
	}
	if o.Backup.Total > 0 {
		o.Backup.Pct = float64(o.Backup.InRPO) * 100 / float64(o.Backup.Total)
	}
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM patch_status p JOIN agents g ON g.id=p.agent_id
		WHERE NOT p.installed AND ($1 = '' OR g.tenant_id = $1::uuid) AND ($2 = '' OR g.branch_id = $2::uuid)`, tenantID, branchID).
		Scan(&o.PendingPatches); err != nil {
		return nil, err
	}
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id
		WHERE a.status <> 'closed' AND ($1 = '' OR a.tenant_id = $1::uuid) AND ($2 = '' OR g.branch_id = $2::uuid)`, tenantID, branchID).
		Scan(&o.OpenAlerts); err != nil {
		return nil, err
	}
	_ = s.DB.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM network_sites s WHERE s.enabled AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_devices d JOIN network_sites s ON s.id=d.site_id WHERE ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_devices d JOIN network_sites s ON s.id=d.site_id WHERE d.status='up' AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_devices d JOIN network_sites s ON s.id=d.site_id WHERE d.status='down' AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_devices d JOIN network_sites s ON s.id=d.site_id WHERE d.status IN ('warn','warning','degraded') AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_alerts a JOIN network_sites s ON s.id=a.site_id WHERE a.status='open' AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_checks c JOIN network_devices d ON d.id=c.device_id JOIN network_sites s ON s.id=d.site_id
				WHERE c.enabled AND c.last_ok IS TRUE AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)),
			(SELECT count(*) FROM network_checks c JOIN network_devices d ON d.id=c.device_id JOIN network_sites s ON s.id=d.site_id
				WHERE c.enabled AND c.last_ok IS FALSE AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid))`,
		tenantID, branchID).
		Scan(&o.Network.Sites, &o.Network.Devices, &o.Network.Up, &o.Network.Down, &o.Network.Warn,
			&o.Network.Alerts, &o.Network.ChecksOk, &o.Network.ChecksDown)
	rows, err := s.DB.Query(ctx, `SELECT a.id::text, a.severity, a.title, COALESCE(g.hostname,'—'), a.status::text, a.created_at
		FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id
		WHERE ($1 = '' OR a.tenant_id = $1::uuid) AND ($2 = '' OR g.branch_id = $2::uuid)
		ORDER BY a.created_at DESC LIMIT 8`, tenantID, branchID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a AlertRow
		if err := rows.Scan(&a.ID, &a.Severity, &a.Title, &a.Host, &a.Status, &a.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		o.RecentAlerts = append(o.RecentAlerts, a)
	}
	rows.Close()
	rows, err = s.DB.Query(ctx, `SELECT to_char(d, 'YYYY-MM-DD'),
		(SELECT count(*) FROM security_events e JOIN agents g ON g.id=e.agent_id
			WHERE e.event_id=4625 AND e.time_created >= d AND e.time_created < d + interval '1 day'
			AND ($1 = '' OR g.tenant_id = $1::uuid) AND ($2 = '' OR g.branch_id = $2::uuid)),
		(SELECT count(*) FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id
			WHERE a.created_at >= d AND a.created_at < d + interval '1 day'
			AND ($1 = '' OR a.tenant_id = $1::uuid) AND ($2 = '' OR g.branch_id = $2::uuid))
		FROM generate_series(date_trunc('day', now()) - interval '6 days', date_trunc('day', now()), interval '1 day') d`, tenantID, branchID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p TrendPoint
		if err := rows.Scan(&p.Day, &p.FailedLogons, &p.Alerts); err != nil {
			rows.Close()
			return nil, err
		}
		o.Trend = append(o.Trend, p)
	}
	rows.Close()
	agents, err := s.ListAgents(ctx, tenantID, branchID)
	if err != nil {
		return nil, err
	}
	o.Hosts = agents
	o.OTA.LatestVersion, _ = s.LatestRelease(ctx)
	for _, a := range agents {
		if CompareVersions(a.AgentVersion, o.OTA.LatestVersion) > 0 {
			o.OTA.LatestVersion = a.AgentVersion
		}
		if a.Status == "revoked" {
			continue
		}
		if a.Outdated {
			o.AgentsOutdated++
			o.OTA.Outdated++
		} else {
			o.OTA.UpToDate++
		}
	}
	return o, nil
}
