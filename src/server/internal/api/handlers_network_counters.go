package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

// Built-in performance counter presets ("Create counter" wizard).
// Applied as network_checks kind=snmp_oid on a device.
type counterPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
	NeedsIndex  bool   `json:"needs_index"`
	OIDs        []struct {
		Name string `json:"name"`
		OID  string `json:"oid"` // may contain {n} for ifIndex
		Unit string `json:"unit"`
		Kind string `json:"kind"` // gauge|counter
	} `json:"oids"`
}

func counterPresets() []counterPreset {
	type oid = struct {
		Name string `json:"name"`
		OID  string `json:"oid"`
		Unit string `json:"unit"`
		Kind string `json:"kind"`
	}
	mk := func(id, name, cat, desc string, needsIdx bool, oids []oid) counterPreset {
		p := counterPreset{ID: id, Name: name, Category: cat, Description: desc, NeedsIndex: needsIdx}
		p.OIDs = oids
		return p
	}
	return []counterPreset{
		mk("if_traffic", "Ruch interfejsu (ifIn/ifOut)", "network",
			"IF-MIB octets IN/OUT dla wybranego ifIndex (np. 1 = first iface).", true,
			[]oid{
				{Name: "ifInOctets", OID: "1.3.6.1.2.1.2.2.1.10.{n}", Unit: "octets", Kind: "counter"},
				{Name: "ifOutOctets", OID: "1.3.6.1.2.1.2.2.1.16.{n}", Unit: "octets", Kind: "counter"},
			}),
		mk("if_errors", "Błędy interfejsu", "network",
			"ifInErrors / ifOutErrors dla ifIndex.", true,
			[]oid{
				{Name: "ifInErrors", OID: "1.3.6.1.2.1.2.2.1.14.{n}", Unit: "errors", Kind: "counter"},
				{Name: "ifOutErrors", OID: "1.3.6.1.2.1.2.2.1.20.{n}", Unit: "errors", Kind: "counter"},
			}),
		mk("if_oper_status", "Status operacyjny interfejsu", "network",
			"ifOperStatus (1=up …) dla ifIndex.", true,
			[]oid{
				{Name: "ifOperStatus", OID: "1.3.6.1.2.1.2.2.1.8.{n}", Unit: "enum", Kind: "gauge"},
			}),
		mk("hr_cpu", "CPU (HOST-RESOURCES)", "host",
			"hrProcessorLoad — średnie obciążenie procesora (OID .1.3.6.1.2.1.25.3.3.1.2.1).", false,
			[]oid{
				{Name: "hrProcessorLoad", OID: "1.3.6.1.2.1.25.3.3.1.2.1", Unit: "%", Kind: "gauge"},
			}),
		mk("hr_storage", "Pamięć / storage (HOST-RESOURCES)", "host",
			"hrStorageUsed / hrStorageSize dla indeksu storage (domyślnie 1).", true,
			[]oid{
				{Name: "hrStorageUsed", OID: "1.3.6.1.2.1.25.2.3.1.6.{n}", Unit: "units", Kind: "gauge"},
				{Name: "hrStorageSize", OID: "1.3.6.1.2.1.25.2.3.1.5.{n}", Unit: "units", Kind: "gauge"},
			}),
		mk("sys_uptime", "System uptime", "system",
			"SNMPv2-MIB sysUpTimeInstance.", false,
			[]oid{
				{Name: "sysUpTime", OID: "1.3.6.1.2.1.1.3.0", Unit: "timeticks", Kind: "counter"},
			}),
		mk("custom", "Własny OID", "custom",
			"Podaj OID ręcznie (jeden licznik).", false,
			nil),
	}
}

func (s *Server) handleNetworkCounterPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"presets": counterPresets()})
}

// handleDeviceCounterCreate creates snmp_oid performance counters on a device.
func (s *Server) handleDeviceCounterCreate(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	var req struct {
		PresetID    string   `json:"preset_id"`
		Name        string   `json:"name"`
		Community   string   `json:"community"`
		OID         string   `json:"oid"` // custom
		IfIndex     int      `json:"if_index"`
		IntervalSec int      `json:"interval_sec"`
		WarnAt      *float64 `json:"warn_at"`
		CritAt      *float64 `json:"crit_at"`
		TOTPCode    string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	presetID := strings.TrimSpace(strings.ToLower(req.PresetID))
	community := strings.TrimSpace(req.Community)
	if community == "" {
		community = "public"
	}
	interval := req.IntervalSec
	if interval == 0 {
		interval = 60
	}
	if interval < 15 || interval > 86400 {
		writeErr(w, 400, "bad_interval", "interval_sec 15–86400")
		return
	}

	var entries []struct{ Name, OID, Unit, Kind string }
	var presetName string
	if presetID == "custom" || presetID == "" {
		oid := strings.TrimSpace(req.OID)
		if oid == "" || !looksLikeOID(oid) {
			writeErr(w, 400, "bad_oid", "Podaj poprawny OID (np. 1.3.6.1.2.1.1.5.0).")
			return
		}
		nm := strings.TrimSpace(req.Name)
		if nm == "" {
			nm = "Licznik " + oid
		}
		entries = append(entries, struct{ Name, OID, Unit, Kind string }{nm, oid, "", "gauge"})
		presetName = "custom"
	} else {
		presets := counterPresets()
		var found *counterPreset
		for i := range presets {
			if presets[i].ID == presetID {
				found = &presets[i]
				break
			}
		}
		if found == nil {
			writeErr(w, 404, "not_found", "Nieznany preset licznika.")
			return
		}
		if found.NeedsIndex && req.IfIndex <= 0 {
			writeErr(w, 400, "if_index_required", "Ten licznik wymaga if_index / indeksu (≥1).")
			return
		}
		idx := req.IfIndex
		if idx <= 0 {
			idx = 1
		}
		presetName = found.Name
		for _, o := range found.OIDs {
			oid := strings.ReplaceAll(o.OID, "{n}", strconv.Itoa(idx))
			nm := o.Name
			if found.NeedsIndex {
				nm = fmt.Sprintf("%s · ifIndex %d", o.Name, idx)
			}
			if label := strings.TrimSpace(req.Name); label != "" {
				nm = label + " · " + o.Name
			}
			entries = append(entries, struct{ Name, OID, Unit, Kind string }{nm, oid, o.Unit, o.Kind})
		}
	}
	if len(entries) == 0 {
		writeErr(w, 400, "empty", "Brak OID do utworzenia.")
		return
	}

	var created []map[string]any
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, e := range entries {
			params := map[string]any{
				"community": community,
				"oid":       e.OID,
				"unit":      e.Unit,
				"kind":      e.Kind,
				"counter":   true,
				"preset":    presetName,
			}
			if req.WarnAt != nil {
				params["warn_at"] = *req.WarnAt
			}
			if req.CritAt != nil {
				params["crit_at"] = *req.CritAt
			}
			raw, _ := json.Marshal(params)
			checkName := cleanText(e.Name, 120)
			var cid string
			if err := tx.QueryRow(r.Context(), `
				INSERT INTO network_checks (device_id, kind, name, params, interval_sec, enabled, fail_threshold)
				VALUES ($1::uuid, 'snmp_oid', $2, $3::jsonb, $4, true, 3)
				RETURNING id::text`, deviceID, checkName, raw, interval).Scan(&cid); err != nil {
				return audit.Entry{}, err
			}
			created = append(created, map[string]any{"id": cid, "name": checkName, "oid": e.OID})
		}
		return audit.Entry{Action: "network.counter_create", ObjectType: "network_device", ObjectID: deviceID,
			Details: map[string]any{"preset": presetID, "created": len(created), "community_set": community != ""}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "created": created, "count": len(created)})
}

func looksLikeOID(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 200 {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(s, "."), ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}
