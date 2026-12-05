package api

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// RunNetworkDiscovery probes enabled sites whose interval elapsed.
// Prefers an online agent inside the site CIDR (real ICMP); falls back to panel TCP sweep.
func (s *Server) RunNetworkDiscovery(ctx context.Context) (int, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, cidrs, probe_agent_id::text, COALESCE(probe_interval_min, 5)
		FROM network_sites
		WHERE enabled = true
		  AND cardinality(cidrs) > 0
		  AND COALESCE(probe_interval_min, 5) > 0
		  AND (last_probe_at IS NULL OR last_probe_at < now() - make_interval(mins => GREATEST(COALESCE(probe_interval_min, 5), 1)))`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type site struct {
		id, probe string
		cidrs     []string
		interval  int
	}
	var due []site
	for rows.Next() {
		var it site
		var probe *string
		if err := rows.Scan(&it.id, &it.cidrs, &probe, &it.interval); err != nil {
			return 0, err
		}
		if probe != nil {
			it.probe = *probe
		}
		due = append(due, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	started := 0
	for _, it := range due {
		targets, err := s.buildProbeTargets(ctx, it.id, it.cidrs)
		if err != nil || len(targets) == 0 {
			continue
		}
		probeID := it.probe
		if probeID == "" {
			probeID = s.pickProbeAgentInCIDR(ctx, it.cidrs)
		}
		if probeID == "" {
			_, _ = s.Store.DB.Exec(ctx, `UPDATE network_sites SET last_probe_at=now() WHERE id=$1::uuid`, it.id)
			go s.runPanelProbeJob(it.id, it.cidrs, targets)
			started++
			continue
		}
		var st string
		err = s.Store.DB.QueryRow(ctx, `SELECT status::text FROM agents WHERE id=$1::uuid`, probeID).Scan(&st)
		if err != nil || st == "revoked" {
			_, _ = s.Store.DB.Exec(ctx, `UPDATE network_sites SET last_probe_at=now() WHERE id=$1::uuid`, it.id)
			go s.runPanelProbeJob(it.id, it.cidrs, targets)
			started++
			continue
		}
		err = pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
			_, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, probeID, "network_probe",
				map[string]any{"site_id": it.id, "cidrs": it.cidrs, "targets": targets, "source": "auto"},
				30*time.Minute, nil, nil)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE network_sites SET last_probe_at=now(), probe_agent_id=$2::uuid WHERE id=$1::uuid`, it.id, probeID)
			return err
		})
		if err != nil {
			slog.Error("network discovery enqueue", "site", it.id, "err", err)
			continue
		}
		started++
	}
	return started, nil
}

func (s *Server) pickProbeAgentInCIDR(ctx context.Context, cidrs []string) string {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, COALESCE(host(last_ip),'')
		FROM agents
		WHERE status='active' AND last_heartbeat_at > now() - interval '3 minutes'
		ORDER BY last_heartbeat_at DESC`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	nets := parseIPv4Nets(cidrs)
	if len(nets) == 0 {
		return ""
	}
	for rows.Next() {
		var id, ip string
		if err := rows.Scan(&id, &ip); err != nil {
			return ""
		}
		addr := net.ParseIP(ip)
		if addr == nil {
			continue
		}
		for _, n := range nets {
			if n.Contains(addr) {
				return id
			}
		}
	}
	return ""
}

func parseIPv4Nets(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil || n == nil || n.IP.To4() == nil {
			continue
		}
		out = append(out, n)
	}
	return out
}
