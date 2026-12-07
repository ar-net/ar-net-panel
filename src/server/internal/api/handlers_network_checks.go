package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

func (s *Server) handleDeviceChecks(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.id::text, c.device_id::text, c.kind, c.name, c.params,
			COALESCE(c.snmp_v3_cred_id::text,''),
			c.interval_sec, c.enabled,
			c.threshold_ms, c.fail_threshold, c.consecutive_fails, c.last_run_at, c.last_ok,
			c.last_latency_ms, c.last_packet_loss_pct, c.last_message, c.created_at
		FROM network_checks c WHERE c.device_id=$1::uuid
		ORDER BY c.kind, c.name, c.created_at`, deviceID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, did, kind, name, lastMsg, snmpV3CredID string
		var params []byte
		var interval, failTh, consec int
		var enabled bool
		var thr, lastLat, lastLoss *float64
		var lastOK *bool
		var lastRun, created *time.Time
		if err := rows.Scan(&id, &did, &kind, &name, &params, &snmpV3CredID, &interval, &enabled,
			&thr, &failTh, &consec, &lastRun, &lastOK, &lastLat, &lastLoss, &lastMsg, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var p any
		_ = json.Unmarshal(params, &p)
		list = append(list, map[string]any{
			"id": id, "device_id": did, "kind": kind, "name": name, "params": p,
			"snmp_v3_cred_id": snmpV3CredID,
			"interval_sec": interval, "enabled": enabled, "threshold_ms": thr,
			"fail_threshold": failTh, "consecutive_fails": consec,
			"last_run_at": lastRun, "last_ok": lastOK, "last_latency_ms": lastLat,
			"last_packet_loss_pct": lastLoss,
			"last_message": lastMsg, "created_at": created,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"checks": list})
}

func (s *Server) handleDeviceCheckCreate(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	var req struct {
		Kind         string         `json:"kind"`
		Name         string         `json:"name"`
		Params       map[string]any `json:"params"`
		SNMPV3CredID string         `json:"snmp_v3_cred_id"` // for snmp_v3 checks
		IntervalSec  int            `json:"interval_sec"`
		ThresholdMs   *float64       `json:"threshold_ms"`
		FailThreshold int            `json:"fail_threshold"`
		Enabled       *bool          `json:"enabled"`
		TOTPCode      string         `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "icmp", "tcp_port", "http", "snmp", "snmp_oid", "snmp_v3", "smb", "pop3", "imap", "sql":
	default:
		writeErr(w, 400, "bad_kind", "kind: icmp | tcp_port | http | snmp | snmp_oid | snmp_v3 | smb | pop3 | imap | sql")
		return
	}
	if req.IntervalSec == 0 {
		req.IntervalSec = 60
	}
	if req.IntervalSec < 15 || req.IntervalSec > 86400 {
		writeErr(w, 400, "bad_interval", "interval_sec 15–86400")
		return
	}
	if req.FailThreshold <= 0 {
		req.FailThreshold = 2
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}
	params, _ := json.Marshal(req.Params)
	snmpV3CredID := strings.TrimSpace(req.SNMPV3CredID)
	if snmpV3CredID != "" && !reUUID.MatchString(snmpV3CredID) {
		snmpV3CredID = ""
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO network_checks (device_id, kind, name, params, snmp_v3_cred_id, interval_sec, enabled, threshold_ms, fail_threshold)
			VALUES ($1::uuid,$2,$3,$4::jsonb,NULLIF($5,'')::uuid,$6,$7,$8,$9) RETURNING id::text`,
			deviceID, kind, cleanText(req.Name, 120), params, snmpV3CredID, req.IntervalSec, enabled, req.ThresholdMs, req.FailThreshold,
		).Scan(&id)
		return audit.Entry{Action: "network.check_create", ObjectType: "network_check", ObjectID: id,
			Details: map[string]any{"device_id": deviceID, "kind": kind}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleCheckPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	var deviceID string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT device_id::text FROM network_checks WHERE id=$1::uuid`, id).Scan(&deviceID); err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	var req struct {
		Name          *string        `json:"name"`
		Params        map[string]any `json:"params"`
		IntervalSec   *int           `json:"interval_sec"`
		ThresholdMs   *float64       `json:"threshold_ms"`
		FailThreshold *int           `json:"fail_threshold"`
		Enabled       *bool          `json:"enabled"`
		TOTPCode      string         `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var name string
		var params []byte
		var interval, failTh int
		var enabled bool
		var thr *float64
		if err := tx.QueryRow(r.Context(), `
			SELECT name, params, interval_sec, enabled, threshold_ms, fail_threshold
			FROM network_checks WHERE id=$1::uuid`, id).Scan(&name, &params, &interval, &enabled, &thr, &failTh); err != nil {
			return audit.Entry{}, err
		}
		if req.Name != nil {
			name = cleanText(*req.Name, 120)
		}
		if req.Params != nil {
			params, _ = json.Marshal(req.Params)
		}
		if req.IntervalSec != nil {
			interval = *req.IntervalSec
		}
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		if req.ThresholdMs != nil {
			thr = req.ThresholdMs
		}
		if req.FailThreshold != nil {
			failTh = *req.FailThreshold
		}
		if interval < 15 || interval > 86400 {
			return audit.Entry{}, userErr{400, "bad_interval", "interval_sec 15–86400"}
		}
		if failTh < 1 || failTh > 20 {
			return audit.Entry{}, userErr{400, "bad_fail_threshold", "fail_threshold 1–20"}
		}
		_, err := tx.Exec(r.Context(), `
			UPDATE network_checks SET name=$2, params=$3::jsonb, interval_sec=$4, enabled=$5,
				threshold_ms=$6, fail_threshold=$7 WHERE id=$1::uuid`,
			id, name, params, interval, enabled, thr, failTh)
		return audit.Entry{Action: "network.check_update", ObjectType: "network_check", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleCheckDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	var deviceID string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT device_id::text FROM network_checks WHERE id=$1::uuid`, id).Scan(&deviceID); err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if r.ContentLength != 0 {
		_ = decode(w, r, &req)
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `DELETE FROM network_checks WHERE id=$1::uuid`, id)
		return audit.Entry{Action: "network.check_delete", ObjectType: "network_check", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleCheckResults(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	var deviceID string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT device_id::text FROM network_checks WHERE id=$1::uuid`, id).Scan(&deviceID); err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	limit := 50
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, observed_at, ok, latency_ms, message, details
		FROM network_check_results WHERE check_id=$1::uuid
		ORDER BY observed_at DESC LIMIT $2`, id, limit)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var rid int64
		var at time.Time
		var ok bool
		var lat *float64
		var msg string
		var details []byte
		if err := rows.Scan(&rid, &at, &ok, &lat, &msg, &details); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var det map[string]any
		_ = json.Unmarshal(details, &det)
		var loss any
		if det != nil {
			loss = det["packet_loss_pct"]
		}
		list = append(list, map[string]any{
			"id": rid, "observed_at": at, "ok": ok, "latency_ms": lat,
			"packet_loss_pct": loss, "message": msg, "details": det,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"results": list})
}

func (s *Server) handleCheckRun(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var c dueCheck
	var params []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT c.id::text, c.device_id::text, d.site_id::text, host(d.ip), c.kind, c.params,
			c.interval_sec, c.threshold_ms, c.fail_threshold, COALESCE(s.probe_agent_id::text,''), c.name,
			COALESCE(c.snmp_v3_cred_id::text,'')
		FROM network_checks c
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE c.id=$1::uuid`, id).Scan(&c.ID, &c.DeviceID, &c.SiteID, &c.IP, &c.Kind, &params,
		&c.IntervalSec, &c.ThresholdMs, &c.FailThreshold, &c.ProbeAgentID, &c.Name, &c.SNMPV3CredID)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono checka.")
		return
	}
	if !s.deviceInScope(w, r, c.DeviceID) {
		return
	}
	c.Params = params
	via, err := s.enqueueOrRunChecks(r.Context(), []dueCheck{c})
	if err != nil {
		slog.Error("check run", "id", id, "err", err)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "via": via, "note": "Check uruchomiony (" + via + ")."})
}

func (s *Server) handleDeviceStatusHistory(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, observed_at, status, source FROM network_device_status_history
		WHERE device_id=$1::uuid ORDER BY observed_at DESC LIMIT 100`, deviceID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var rid int64
		var at time.Time
		var status, source string
		if err := rows.Scan(&rid, &at, &status, &source); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{"id": rid, "observed_at": at, "status": status, "source": source})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"history": list})
}

func (s *Server) deviceInScope(w http.ResponseWriter, r *http.Request, deviceID string) bool {
	tid, bid := requestScope(r)
	var ok bool
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT EXISTS(
			SELECT 1 FROM network_devices d JOIN network_sites s ON s.id=d.site_id
			WHERE d.id=$1::uuid AND ($2 = '' OR s.tenant_id=$2::uuid) AND ($3 = '' OR s.branch_id=$3::uuid)
		)`, deviceID, tid, bid).Scan(&ok)
	if err != nil || !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return false
	}
	return true
}
