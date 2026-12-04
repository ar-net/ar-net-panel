package store

import (
	"context"
	"fmt"
	"math/rand"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// SeedDemo inserts clearly-labelled sample data (tenants "DEMO …") so every view can be
// presented without real agents/Nakivo. Idempotent: does nothing if demo tenants exist.
func (s *Store) SeedDemo(ctx context.Context, now time.Time) (bool, error) {
	var exists bool
	if err := s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE slug LIKE 'demo-%')`).Scan(&exists); err != nil || exists {
		return false, err
	}
	rng := rand.New(rand.NewSource(20261103))
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		tenants := map[string]string{}
		for _, t := range [][2]string{{"DEMO Klient A — Urząd Gminy", "demo-a"}, {"DEMO Klient B — Kancelaria", "demo-b"}, {"DEMO Klient C — Przychodnia", "demo-c"}} {
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO tenants (name, slug) VALUES ($1,$2) RETURNING id::text`, t[0], t[1]).Scan(&id); err != nil {
				return err
			}
			tenants[t[1]] = id
			if _, err := tx.Exec(ctx, `INSERT INTO tenant_agent_policy (tenant_id, min_agent_version) VALUES ($1,'1.3.0')`, id); err != nil {
				return err
			}
		}
		branches := map[string]string{}
		for _, b := range []struct{ tenant, name, code, city string }{
			{"demo-a", "Urząd — siedziba", "UG-HQ", "Szczecin"},
			{"demo-a", "Urząd — filia", "UG-FIL", "Goleniów"},
			{"demo-b", "Kancelaria — biuro", "KANC", "Warszawa"},
			{"demo-c", "Przychodnia — główna", "PRZ", "Poznań"},
		} {
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO branches (tenant_id, name, code, city) VALUES ($1::uuid,$2,$3,$4) RETURNING id::text`,
				tenants[b.tenant], b.name, b.code, b.city).Scan(&id); err != nil {
				return err
			}
			branches[b.tenant+"/"+b.code] = id
		}
		type ag struct {
			tenant, branch, host, os, ver, status string
			hbMin                                 int
		}
		agents := []ag{
			{"demo-a", "UG-HQ", "UG-DC01", "Windows Server 2022 Standard", "1.4.0", "active", 1},
			{"demo-a", "UG-HQ", "UG-SQL01", "Windows Server 2019 Standard", "1.3.2", "active", 1},
			{"demo-a", "UG-FIL", "UG-FS01", "Windows Server 2022 Standard", "1.4.0", "active", 2},
			{"demo-a", "UG-FIL", "UG-WS-SEKR01", "Windows 11 Pro 23H2", "1.3.2", "active", 1},
			{"demo-b", "KANC", "KANC-RDS01", "Windows Server 2022 Datacenter", "1.4.0", "active", 1},
			{"demo-b", "KANC", "KANC-WS014", "Windows 11 Pro 24H2", "1.2.9", "active", 3},
			{"demo-c", "PRZ", "PRZ-FS02", "Windows Server 2016 Standard", "1.2.9", "active", 190},
			{"demo-c", "PRZ", "PRZ-APP01", "Windows Server 2019 Standard", "1.4.0", "pending", -1},
		}
		ids := make([]string, len(agents))
		for i, a := range agents {
			var hb any
			if a.hbMin >= 0 {
				hb = now.Add(-time.Duration(a.hbMin) * time.Minute)
			}
			bid := branches[a.tenant+"/"+a.branch]
			if err := tx.QueryRow(ctx, `INSERT INTO agents (tenant_id, branch_id, hostname, machine_guid, os_version, agent_version, status, last_heartbeat_at, last_ip, cert_serial, cert_not_after)
				VALUES ($1,$2::uuid,$3,$4,$5,$6,$7::agent_status,$8,$9,$10,$11) RETURNING id::text`,
				tenants[a.tenant], bid, a.host, fmt.Sprintf("demo-%04x-%04x", rng.Intn(65535), rng.Intn(65535)), a.os, a.ver, a.status, hb,
				fmt.Sprintf("10.%d.0.%d", 10+i%3, 10+i), fmt.Sprintf("%016X", rng.Int63()), now.AddDate(0, 0, 30+rng.Intn(60))).Scan(&ids[i]); err != nil {
				return err
			}
		}
		// security events: last 7 days
		accounts := []string{"administrator", "admin", "kowalski.j", "nowak.a", "backup_svc", "test", "user1"}
		var srcIPs []netip.Addr
		for _, ip := range []string{"185.220.101.34", "45.155.205.99", "10.10.0.55", "192.168.1.77", "91.240.118.5", "10.11.0.21"} {
			srcIPs = append(srcIPs, netip.MustParseAddr(ip))
		}
		var rows [][]any
		for d := 6; d >= 0; d-- {
			day := now.AddDate(0, 0, -d)
			n := 60 + rng.Intn(120)
			if d == 3 {
				n += 140 // brute-force spike
			}
			for i := 0; i < n; i++ {
				ai := rng.Intn(len(ids) - 1)
				t := day.Add(-time.Duration(rng.Intn(24*60)) * time.Minute)
				if t.After(now) {
					t = now.Add(-time.Duration(rng.Intn(60)) * time.Minute)
				}
				rows = append(rows, []any{ids[ai], 4625, t, accounts[rng.Intn(len(accounts))], srcIPs[rng.Intn(len(srcIPs))], 3 + 7*rng.Intn(2), "medium"})
			}
			for i := 0; i < 15; i++ {
				ai := rng.Intn(len(ids) - 1)
				rows = append(rows, []any{ids[ai], 4624, day.Add(-time.Duration(rng.Intn(24*60)) * time.Minute), accounts[rng.Intn(3)], srcIPs[2+rng.Intn(2)], []int{2, 3, 10}[rng.Intn(3)], "info"})
			}
		}
		rows = append(rows,
			[]any{ids[0], 1102, now.Add(-25 * time.Minute), "administrator", nil, nil, "critical"},
			[]any{ids[4], 4740, now.Add(-2 * time.Hour), "kowalski.j", srcIPs[1], nil, "high"},
			[]any{ids[0], 4720, now.Add(-26 * time.Hour), "svc_tmp", nil, nil, "high"},
			[]any{ids[0], 4732, now.Add(-26 * time.Hour), "svc_tmp", nil, nil, "high"},
			[]any{ids[1], 4672, now.Add(-3 * time.Hour), "administrator", srcIPs[2], nil, "info"},
		)
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"security_events"}, []string{"agent_id", "event_id", "time_created", "account", "source_ip", "logon_type", "severity"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		alerts := []struct {
			agent                    int
			kind, sev, title, status string
			ago                      time.Duration
		}{
			{0, "log_cleared", "critical", "Wyczyszczono dziennik Security (1102)", "open", 25 * time.Minute},
			{4, "brute_force", "high", "Brute force: 34× 4625 w 10 min z 45.155.205.99", "open", 2 * time.Hour},
			{-1, "rpo_exceeded", "warning", "RPO przekroczone: job „PRZ-SQL-nightly”", "open", 5 * time.Hour},
			{6, "agent_offline", "warning", "Agent offline > 3 min", "ack", 3 * time.Hour},
			{0, "new_admin", "high", "Nowe konto dodane do Administrators (4720/4732)", "closed", 26 * time.Hour},
		}
		for _, a := range alerts {
			var agent any
			if a.agent >= 0 {
				agent = ids[a.agent]
			}
			var closedAt any
			if a.status == "closed" {
				closedAt = now.Add(-a.ago + 2*time.Hour)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, status, created_at, closed_at)
				VALUES ((SELECT tenant_id FROM agents WHERE id=$1::uuid), $1::uuid, $2, $3, $4, $5::alert_status, $6, $7)`,
				agent, a.kind, a.sev, a.title, a.status, now.Add(-a.ago), closedAt); err != nil {
				return err
			}
		}
		kbs := []struct{ kb, title, cls, sev string }{
			{"KB5044284", "2026-10 Cumulative Update for Windows Server 2022", "Security Updates", "Critical"},
			{"KB5044277", "2026-10 Cumulative Update for Windows Server 2019", "Security Updates", "Critical"},
			{"KB5043050", "Servicing Stack Update", "Updates", "Important"},
			{"KB890830", "Windows Malicious Software Removal Tool", "Update Rollups", "Moderate"},
			{"KB5044033", ".NET Framework 4.8.1 Cumulative Update", "Security Updates", "Important"},
		}
		for i, id := range ids[:7] {
			for j, k := range kbs {
				if (i+j)%3 == 0 {
					continue
				}
				installed := (i+j)%4 == 0
				if _, err := tx.Exec(ctx, `INSERT INTO patch_status (agent_id, kb, title, classification, severity, installed, reboot_required, detected_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
					id, k.kb, k.title, k.cls, k.sev, installed, !installed && k.sev == "Critical", now.Add(-time.Duration(1+rng.Intn(72))*time.Hour)); err != nil {
					return err
				}
			}
		}
		jobs := []struct {
			name, typ     string
			rpo           int
			okAgo, runAgo time.Duration
			status        string
		}{
			{"UG-DC01 — VM backup", "vmware", 1440, 6 * time.Hour, 6 * time.Hour, "successful"},
			{"UG-SQL01 — VM + log", "hyperv", 720, 3 * time.Hour, 3 * time.Hour, "successful"},
			{"UG-FS01 — pliki", "physical", 1440, 20 * time.Hour, 20 * time.Hour, "successful"},
			{"KANC-RDS01 — VM backup", "hyperv", 1440, 9 * time.Hour, 9 * time.Hour, "successful"},
			{"PRZ-SQL-nightly", "vmware", 1440, 50 * time.Hour, 2 * time.Hour, "failed"},
			{"Backup copy → S3 (immutable)", "backup_copy", 2880, 22 * time.Hour, 22 * time.Hour, "successful"},
		}
		for i, j := range jobs {
			if _, err := tx.Exec(ctx, `INSERT INTO backup_jobs (external_id, name, type, rpo_minutes, last_run_at, last_success_at, last_status) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				fmt.Sprintf("demo-job-%d", i+1), j.name, j.typ, j.rpo, now.Add(-j.runAgo), now.Add(-j.okAgo), j.status); err != nil {
				return err
			}
		}
		for _, r := range [][3]string{{"1.2.9", "stable", "withdrawn"}, {"1.3.2", "stable", "published"}, {"1.4.0", "canary", "published"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO agent_releases (version, channel, status, sha256, size, released_at, notes) VALUES ($1,$2,$3,$4,$5,$6,'DEMO')`,
				r[0], r[1], r[2], fmt.Sprintf("%064x", rng.Uint64()), 18_000_000+rng.Intn(2_000_000), now.AddDate(0, 0, -rng.Intn(60))); err != nil {
				return err
			}
		}
		return nil
	})
	return err == nil, err
}
