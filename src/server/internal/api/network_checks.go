package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentapi"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

const networkCheckMinAgent = "0.6.0"

type dueCheck struct {
	ID, DeviceID, SiteID, IP, Kind string
	Params                         []byte
	IntervalSec                    int
	ThresholdMs                    *float64
	FailThreshold                  int
	ProbeAgentID                   string
	Name                           string
	SNMPV3CredID                   string // for snmp_v3 checks
}

// RunNetworkChecks finds enabled checks whose interval elapsed and runs them
// via the site probe agent (or panel host for icmp/tcp/http).
func (s *Server) RunNetworkChecks(ctx context.Context) (int, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT c.id::text, c.device_id::text, d.site_id::text, host(d.ip), c.kind, c.params,
		       c.interval_sec, c.threshold_ms, c.fail_threshold, COALESCE(s.probe_agent_id::text,''), c.name,
		       COALESCE(c.snmp_v3_cred_id::text,'')
		FROM network_checks c
		JOIN network_devices d ON d.id = c.device_id
		JOIN network_sites s ON s.id = d.site_id
		WHERE c.enabled = true
		  AND s.enabled = true
		  AND (c.last_run_at IS NULL OR c.last_run_at < now() - make_interval(secs => GREATEST(c.interval_sec, 15)))
		ORDER BY c.last_run_at NULLS FIRST
		LIMIT 200`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var due []dueCheck
	for rows.Next() {
		var it dueCheck
		var params []byte
		if err := rows.Scan(&it.ID, &it.DeviceID, &it.SiteID, &it.IP, &it.Kind, &params,
			&it.IntervalSec, &it.ThresholdMs, &it.FailThreshold, &it.ProbeAgentID, &it.Name, &it.SNMPV3CredID); err != nil {
			return 0, err
		}
		it.Params = params
		due = append(due, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(due) == 0 {
		return 0, nil
	}

	byAgent := map[string][]dueCheck{}
	var panel []dueCheck
	for _, c := range due {
		agentID := c.ProbeAgentID
		if agentID == "" {
			agentID = s.pickProbeAgentInCIDR(ctx, siteCIDRs(ctx, s, c.SiteID))
		}
		// Prefer agent when available (real ICMP/SNMP); panel for tcp/http without agent.
		if agentID == "" {
			panel = append(panel, c)
			continue
		}
		byAgent[agentID] = append(byAgent[agentID], c)
	}

	started := 0
	if len(panel) > 0 {
		go s.runPanelChecks(panel)
		started += len(panel)
	}
	for agentID, checks := range byAgent {
		var ver string
		_ = s.Store.DB.QueryRow(ctx, `SELECT COALESCE(agent_version,''), status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&ver, new(string))
		var st string
		_ = s.Store.DB.QueryRow(ctx, `SELECT status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&st)
		if st == "revoked" || st == "" {
			go s.runPanelChecks(checks)
			started += len(checks)
			continue
		}
		if store.CompareVersions(ver, networkCheckMinAgent) < 0 && hasSNMP(checks) {
			// Old agents: panel fallback for non-SNMP; skip SNMP with soft fail later via panel substitute.
			go s.runPanelChecks(checks)
			started += len(checks)
			continue
		}
		payloadChecks := make([]map[string]any, 0, len(checks))
		ids := make([]string, 0, len(checks))
		for _, c := range checks {
			ids = append(ids, c.ID)
			payloadChecks = append(payloadChecks, s.checkToTarget(ctx, c))
		}
		err := pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
			_, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "network_check_run",
				map[string]any{"checks": payloadChecks, "source": "scheduler"},
				15*time.Minute, nil, nil)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE network_checks SET last_run_at=now() WHERE id = ANY($1::uuid[])`, ids)
			return err
		})
		if err != nil {
			slog.Error("network checks enqueue", "agent", agentID, "err", err)
			go s.runPanelChecks(checks)
		}
		started += len(checks)
	}
	return started, nil
}

func hasSNMP(checks []dueCheck) bool {
	for _, c := range checks {
		if c.Kind == "snmp" || c.Kind == "snmp_oid" {
			return true
		}
	}
	return false
}

func siteCIDRs(ctx context.Context, s *Server, siteID string) []string {
	var cidrs []string
	_ = s.Store.DB.QueryRow(ctx, `SELECT cidrs FROM network_sites WHERE id=$1::uuid`, siteID).Scan(&cidrs)
	return cidrs
}

func (s *Server) checkToTarget(ctx context.Context, c dueCheck) map[string]any {
	m := map[string]any{
		"check_id": c.ID,
		"host":     c.IP,
		"kind":     c.Kind,
		"name":     c.Name,
	}
	if c.ThresholdMs != nil {
		m["threshold_ms"] = *c.ThresholdMs
	}
	var params map[string]any
	_ = json.Unmarshal(c.Params, &params)
	for k, v := range params {
		// snmp_oid profile entries use params.kind = gauge|string|counter — must not
		// overwrite the check kind (snmp_oid), or the agent falls through to ICMP ping.
		if strings.EqualFold(k, "kind") {
			m["value_kind"] = v
			continue
		}
		m[k] = v
	}
	// Always restore the network_checks.kind after flattening params.
	m["kind"] = c.Kind
	if c.SNMPV3CredID != "" {
		m["snmp_v3_cred_id"] = c.SNMPV3CredID
	}
	s.attachSNMPv3Creds(ctx, m)
	return m
}

// attachSNMPv3Creds expands snmpv3_cred_id into ephemeral username/auth/priv fields for the agent.
func (s *Server) attachSNMPv3Creds(ctx context.Context, m map[string]any) {
	credID, _ := m["snmpv3_cred_id"].(string)
	if credID == "" {
		if id, ok := m["snmp_v3_cred_id"].(string); ok {
			credID = id
		}
	}
	if credID == "" || !reUUID.MatchString(credID) || s.Box == nil {
		return
	}
	var username, authProto, privProto, secLevel string
	var authEnc, privEnc []byte
	err := s.Store.DB.QueryRow(ctx, `
		SELECT username, COALESCE(auth_protocol,''), auth_passphrase_enc,
		       COALESCE(priv_protocol,''), priv_passphrase_enc, COALESCE(security_level,'authPriv')
		FROM snmp_v3_credentials WHERE id=$1::uuid`, credID).
		Scan(&username, &authProto, &authEnc, &privProto, &privEnc, &secLevel)
	if err != nil {
		return
	}
	m["version"] = 3
	m["username"] = username
	m["auth_protocol"] = authProto
	m["priv_protocol"] = privProto
	m["security_level"] = secLevel
	if len(authEnc) > 0 {
		if plain, e := s.Box.Open(authEnc, nil); e == nil {
			m["auth_passphrase"] = string(plain)
		}
	}
	if len(privEnc) > 0 {
		if plain, e := s.Box.Open(privEnc, nil); e == nil {
			m["priv_passphrase"] = string(plain)
		}
	}
}

// enqueueOrRunChecks routes checks like RunNetworkChecks (agent preferred; panel fallback).
func (s *Server) enqueueOrRunChecks(ctx context.Context, checks []dueCheck) (via string, err error) {
	if len(checks) == 0 {
		return "", nil
	}
	byAgent := map[string][]dueCheck{}
	var panel []dueCheck
	for _, c := range checks {
		agentID := c.ProbeAgentID
		if agentID == "" {
			agentID = s.pickProbeAgentInCIDR(ctx, siteCIDRs(ctx, s, c.SiteID))
		}
		if agentID == "" {
			panel = append(panel, c)
			continue
		}
		byAgent[agentID] = append(byAgent[agentID], c)
	}
	via = "panel"
	if len(byAgent) > 0 {
		via = "agent"
	}
	if len(panel) > 0 && len(byAgent) > 0 {
		via = "agent+panel"
	}
	if len(panel) > 0 {
		go s.runPanelChecks(panel)
	}
	for agentID, list := range byAgent {
		var ver, st string
		_ = s.Store.DB.QueryRow(ctx, `SELECT COALESCE(agent_version,''), status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&ver, &st)
		if st == "revoked" || st == "" {
			go s.runPanelChecks(list)
			continue
		}
		if store.CompareVersions(ver, networkCheckMinAgent) < 0 && hasSNMP(list) {
			go s.runPanelChecks(list)
			continue
		}
		payloadChecks := make([]map[string]any, 0, len(list))
		ids := make([]string, 0, len(list))
		for _, c := range list {
			ids = append(ids, c.ID)
			payloadChecks = append(payloadChecks, s.checkToTarget(ctx, c))
		}
		e := pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
			_, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "network_check_run",
				map[string]any{"checks": payloadChecks, "source": "manual"},
				15*time.Minute, nil, nil)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE network_checks SET last_run_at=now() WHERE id = ANY($1::uuid[])`, ids)
			return err
		})
		if e != nil {
			slog.Error("network checks enqueue manual", "agent", agentID, "err", e)
			go s.runPanelChecks(list)
			if err == nil {
				err = e
			}
		}
	}
	return via, err
}

func (s *Server) runPanelChecks(checks []dueCheck) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	targets := make([]map[string]any, len(checks))
	for i, c := range checks {
		targets[i] = s.checkToTarget(ctx, c)
	}
	results := runPanelProbe(ctx, targets)
	// Attach check_id from targets (panel probe preserves host/kind but not always check_id).
	for i := range results {
		if results[i] == nil {
			results[i] = map[string]any{}
		}
		if _, ok := results[i]["check_id"]; !ok {
			results[i]["check_id"] = checks[i].ID
		}
		results[i]["host"] = checks[i].IP
		results[i]["kind"] = checks[i].Kind
	}
	if err := agentapi.ApplyNetworkCheckResults(ctx, s.Store.DB, results); err != nil {
		slog.Error("panel checks apply", "err", err)
	}
}

func httpProbe(ctx context.Context, url string) (bool, float64, string) {
	url = strings.TrimSpace(url)
	if url == "" {
		return false, 0, "empty url"
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "http://" + url
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, 0, err.Error()
	}
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}}
	start := time.Now()
	resp, err := client.Do(req)
	lat := float64(time.Since(start).Milliseconds())
	if err != nil {
		return false, lat, err.Error()
	}
	defer resp.Body.Close()
	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	return ok, lat, "HTTP " + strconv.Itoa(resp.StatusCode)
}

// RunSnmpInterfacePoll queues snmp_poll_interfaces commands to probe agents
// for network sites that have at least one SNMP check configured (with a community string).
// Called every 5 min from the background worker; stores counters via agentapi command result.
// Requires agent ≥ 0.10.16 (snmp_poll_interfaces command support).
const snmpPollMinAgent = "0.10.16"

func (s *Server) RunSnmpInterfacePoll(ctx context.Context) (int, error) {
	// Find distinct (device_id, ip, community, probe_agent_id) tuples where SNMP checks exist.
	rows, err := s.Store.DB.Query(ctx, `
		SELECT DISTINCT d.id::text, host(d.ip), COALESCE(s.probe_agent_id::text,''),
		       (c.params->>'community'), COALESCE((c.params->>'port'),'161')
		FROM network_checks c
		JOIN network_devices d ON d.id = c.device_id
		JOIN network_sites s ON s.id = d.site_id
		WHERE c.enabled AND s.enabled
		  AND c.kind IN ('snmp','snmp_oid')
		  AND c.params->>'community' IS NOT NULL
		  AND (c.last_run_at IS NULL OR c.last_run_at < now() - interval '5 minutes')
		LIMIT 100`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type target struct {
		deviceID, ip, agentID, community, port string
	}
	var targets []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.deviceID, &t.ip, &t.agentID, &t.community, &t.port); err != nil {
			continue
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return 0, nil
	}

	started := 0
	for _, t := range targets {
		agentID := t.agentID
		if agentID == "" {
			continue // panel cannot do UDP SNMP directly
		}
		var ver, st string
		_ = s.Store.DB.QueryRow(ctx, `SELECT COALESCE(agent_version,''), status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&ver, &st)
		if st == "revoked" || store.CompareVersions(ver, snmpPollMinAgent) < 0 {
			continue
		}
		portStr := t.port
		if portStr == "" {
			portStr = "161"
		}
		err := pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
			_, e := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "snmp_poll_interfaces",
				map[string]any{
					"host":      t.ip,
					"community": t.community,
					"port":      portStr,
					"device_id": t.deviceID,
				}, 2*time.Minute, nil, nil)
			return e
		})
		if err != nil {
			slog.Warn("snmp_poll_interfaces enqueue", "device", t.deviceID, "err", err)
			continue
		}
		started++
	}
	return started, nil
}
