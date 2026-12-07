package api

import (
	"context"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
)

// agentPreferRelay returns whether remotedesk should use Cloud Relay dial-out for this agent.
func (s *Server) agentPreferRelay(ctx context.Context, agentID string) (use bool, reason string) {
	if s.Cfg != nil && s.Cfg.RelayEnabled {
		return true, "server_relay_enabled"
	}
	if s.Agents != nil && s.Agents.AgentReportedBehindNAT(agentID) {
		return true, "agent_behind_nat"
	}
	if s.Store != nil && agentIPOutsideSites(ctx, s.Store.DB, agentID) {
		return true, "ip_outside_site"
	}
	return false, ""
}

// agentIPOutsideSites is true when the agent's last heartbeat IP is not inside any tenant site CIDR.
func agentIPOutsideSites(ctx context.Context, db *pgxpool.Pool, agentID string) bool {
	var lastIP, tenantID string
	if err := db.QueryRow(ctx, `SELECT COALESCE(host(last_ip),''), COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid`, agentID).
		Scan(&lastIP, &tenantID); err != nil || lastIP == "" || tenantID == "" {
		return false
	}
	addr, err := netip.ParseAddr(lastIP)
	if err != nil {
		return false
	}
	rows, err := db.Query(ctx, `SELECT cidrs FROM network_sites WHERE tenant_id=$1::uuid AND enabled`, tenantID)
	if err != nil {
		return false
	}
	defer rows.Close()
	var cidrs []netip.Prefix
	for rows.Next() {
		var raw []string
		if rows.Scan(&raw) != nil {
			continue
		}
		p, err := ipallow.ParseCIDRs(strings.Join(raw, ","))
		if err != nil {
			continue
		}
		cidrs = append(cidrs, p...)
	}
	if len(cidrs) == 0 {
		return false
	}
	m := ipallow.NewMatcher(cidrs)
	return !m.Contains(addr)
}