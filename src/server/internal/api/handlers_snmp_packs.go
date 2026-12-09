package api

// handlers_snmp_packs.go — global SNMP packs for printers (toner) and switches/firewalls (IF-MIB).
// Applies snmp_oid_profiles idempotently across devices in operator scope.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

// snmpDeviceClass picks printer/switch/firewall/ups from type + sysdescr + hostname + known services.
func snmpDeviceClass(deviceType, hostname, vendor, sysdescr string, hasPrintPort bool) string {
	blob := strings.ToLower(strings.Join([]string{deviceType, hostname, vendor, sysdescr}, " "))
	switch {
	case hasPrintPort || deviceType == "printer" ||
		strings.Contains(blob, "printer") || strings.Contains(blob, "mfp") ||
		strings.Contains(blob, "laserjet") || strings.Contains(blob, "officejet") ||
		strings.Contains(blob, "kyocera") || strings.Contains(blob, "xerox") ||
		strings.Contains(blob, "ricoh") || strings.Contains(blob, "brother") ||
		strings.Contains(blob, "lexmark") || strings.Contains(blob, "canon") ||
		strings.Contains(blob, "epson") || strings.Contains(blob, "hp ejet") ||
		strings.Contains(blob, "jetdirect"):
		return "printer"
	case strings.Contains(blob, "ups") || strings.Contains(blob, "apc") ||
		strings.Contains(blob, "eaton") || deviceType == "ups":
		return "ups"
	case deviceType == "firewall" || strings.Contains(blob, "firewall") ||
		strings.Contains(blob, "forti") || strings.Contains(blob, "pfsense") ||
		strings.Contains(blob, "opnsense") || strings.Contains(blob, "sophos") ||
		strings.Contains(blob, "palo alto") ||
		deviceType == "router" || strings.Contains(blob, "router") ||
		(strings.Contains(blob, "gateway") && !strings.Contains(blob, "printer")):
		return "firewall"
	case deviceType == "switch" || strings.Contains(blob, "switch") ||
		strings.Contains(blob, "catalyst") || strings.Contains(blob, "procurve") ||
		strings.Contains(blob, "aruba") || strings.Contains(blob, "juniper") ||
		strings.Contains(blob, "extreme") || strings.Contains(blob, "netgear") ||
		strings.Contains(blob, "cisco ios") || strings.Contains(blob, "nx-os"):
		return "switch"
	default:
		return ""
	}
}

func deviceTypeForClass(class string) string {
	switch class {
	case "printer":
		return "printer"
	case "switch":
		return "switch"
	case "firewall":
		return "firewall"
	case "ups":
		// network_devices.device_type has no dedicated ups enum — keep host, still apply UPS OID pack.
		return ""
	default:
		return ""
	}
}

type snmpPackApplyResult struct {
	DeviceID     string `json:"device_id"`
	IP           string `json:"ip"`
	Class        string `json:"class"`
	Profile      string `json:"profile,omitempty"`
	Created      int    `json:"created"`
	Skipped      int    `json:"skipped"`
	SnmpEnsured  bool   `json:"snmp_ensured"`
	TypeUpdated  bool   `json:"type_updated"`
	SkippedReason string `json:"skipped_reason,omitempty"`
}

func (s *Server) profileNameForClass(class string) string {
	switch class {
	case "printer":
		return "Printer toner (Printer-MIB)"
	case "switch":
		return "Switch IF-MIB (ports overview)"
	case "firewall":
		return "Firewall / router IF-MIB"
	case "ups":
		return "UPS battery (UPS-MIB)"
	default:
		return ""
	}
}

func (s *Server) loadProfileByName(ctx context.Context, name string) (id, class string, oids []snmpProfileOID, err error) {
	var oidsRaw []byte
	err = s.Store.DB.QueryRow(ctx, `
		SELECT id::text, device_class, oids FROM snmp_oid_profiles
		WHERE lower(name)=lower($1) AND enabled LIMIT 1`, name).Scan(&id, &class, &oidsRaw)
	if err != nil {
		return "", "", nil, err
	}
	return id, class, parseSNMPProfileOIDs(oidsRaw), nil
}

func (s *Server) ensureBaseSNMPCheck(ctx context.Context, tx pgx.Tx, deviceID, community string, interval int) (created bool, err error) {
	var existing string
	err = tx.QueryRow(ctx, `
		SELECT id::text FROM network_checks
		WHERE device_id=$1::uuid AND kind='snmp'
		ORDER BY created_at LIMIT 1`, deviceID).Scan(&existing)
	if err != nil && err != pgx.ErrNoRows {
		return false, err
	}
	params, _ := json.Marshal(map[string]any{"community": community, "port": 161, "pack": "global"})
	if existing != "" {
		_, err = tx.Exec(ctx, `
			UPDATE network_checks SET enabled=true, params=$2::jsonb,
				interval_sec=CASE WHEN interval_sec < 15 THEN $3 ELSE interval_sec END
			WHERE id=$1::uuid`, existing, params, interval)
		return false, err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO network_checks (device_id, kind, name, params, interval_sec, enabled, fail_threshold)
		VALUES ($1::uuid, 'snmp', 'SNMP', $2::jsonb, $3, true, 2)`,
		deviceID, params, interval)
	return err == nil, err
}

func (s *Server) upsertProfileOIDChecks(ctx context.Context, tx pgx.Tx, deviceID, profileName, community string, interval int, entries []snmpProfileOID) (created, skipped int, err error) {
	for _, e := range entries {
		var existing string
		err = tx.QueryRow(ctx, `
			SELECT id::text FROM network_checks
			WHERE device_id=$1::uuid AND kind='snmp_oid' AND params->>'oid'=$2
			ORDER BY created_at LIMIT 1`, deviceID, e.OID).Scan(&existing)
		if err != nil && err != pgx.ErrNoRows {
			return created, skipped, err
		}
		params, _ := json.Marshal(map[string]any{
			"community": community,
			"oid":       e.OID,
			"unit":      e.Unit,
			"kind":      e.Kind,
			"profile":   profileName,
			"pack":      "global",
		})
		checkName := cleanText(e.Name, 80)
		if checkName == "" {
			checkName = e.OID
		}
		checkName = cleanText(profileName+" · "+checkName, 120)
		if existing != "" {
			_, err = tx.Exec(ctx, `
				UPDATE network_checks SET name=$2, params=$3::jsonb, enabled=true,
					interval_sec=CASE WHEN interval_sec < 15 THEN $4 ELSE interval_sec END
				WHERE id=$1::uuid`, existing, checkName, params, interval)
			if err != nil {
				return created, skipped, err
			}
			skipped++
			continue
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO network_checks (device_id, kind, name, params, interval_sec, enabled, fail_threshold)
			VALUES ($1::uuid, 'snmp_oid', $2, $3::jsonb, $4, true, 2)`,
			deviceID, checkName, params, interval)
		if err != nil {
			return created, skipped, err
		}
		created++
	}
	return created, skipped, nil
}

func (s *Server) deviceHasPrintPortCheck(ctx context.Context, deviceID string) bool {
	var n int
	_ = s.Store.DB.QueryRow(ctx, `
		SELECT count(*) FROM network_checks
		WHERE device_id=$1::uuid AND enabled
		  AND (
		    (kind='tcp_port' AND COALESCE((params->>'port')::int,0)=9100)
		    OR lower(name) LIKE '%print%'
		  )`, deviceID).Scan(&n)
	return n > 0
}

func (s *Server) applySNMPPackToDevice(ctx context.Context, deviceID, community string, interval int) (snmpPackApplyResult, error) {
	out := snmpPackApplyResult{DeviceID: deviceID}
	var ip, host, vendor, dtype, sysdescr string
	err := s.Store.DB.QueryRow(ctx, `
		SELECT host(ip), COALESCE(hostname,''), COALESCE(vendor,''), COALESCE(device_type,''), COALESCE(snmp_sysdescr,'')
		FROM network_devices WHERE id=$1::uuid`, deviceID).Scan(&ip, &host, &vendor, &dtype, &sysdescr)
	if err != nil {
		return out, err
	}
	out.IP = ip
	hasPrint := s.deviceHasPrintPortCheck(ctx, deviceID)
	class := snmpDeviceClass(dtype, host, vendor, sysdescr, hasPrint)
	out.Class = class
	if class == "" {
		out.SkippedReason = "not_snmp_class"
		return out, nil
	}
	profileName := s.profileNameForClass(class)
	out.Profile = profileName
	_, _, entries, err := s.loadProfileByName(ctx, profileName)
	if err == pgx.ErrNoRows {
		out.SkippedReason = "profile_missing"
		return out, nil
	}
	if err != nil {
		return out, err
	}
	wantType := deviceTypeForClass(class)
	err = pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
		ensured, e := s.ensureBaseSNMPCheck(ctx, tx, deviceID, community, interval)
		if e != nil {
			return e
		}
		out.SnmpEnsured = ensured
		c, sk, e := s.upsertProfileOIDChecks(ctx, tx, deviceID, profileName, community, interval, entries)
		if e != nil {
			return e
		}
		out.Created, out.Skipped = c, sk
		if wantType != "" && (dtype == "" || dtype == "host" || dtype == "unknown") {
			if _, e = tx.Exec(ctx, `UPDATE network_devices SET device_type=$2 WHERE id=$1::uuid`, deviceID, wantType); e != nil {
				return e
			}
			out.TypeUpdated = true
		}
		return nil
	})
	return out, err
}

// handleNetworkSNMPPackEnsure applies printer/switch/firewall/UPS SNMP packs to all in-scope devices.
func (s *Server) handleNetworkSNMPPackEnsure(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Community   string `json:"community"`
		IntervalSec int    `json:"interval_sec"`
		SiteID      string `json:"site_id"`
		DeviceID    string `json:"device_id"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	community := strings.TrimSpace(req.Community)
	if community == "" {
		community = "public"
	}
	interval := req.IntervalSec
	if interval == 0 {
		interval = 300
	}
	if interval < 60 || interval > 86400 {
		writeErr(w, 400, "bad_interval", "interval_sec 60–86400")
		return
	}

	tid, bid := requestScope(r)
	args := []any{tid, bid}
	q := `
		SELECT d.id::text FROM network_devices d
		JOIN network_sites s ON s.id=d.site_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR s.branch_id=$2::uuid)`
	if reUUID.MatchString(strings.TrimSpace(req.SiteID)) {
		if !s.requireSite(w, r, req.SiteID) {
			return
		}
		args = append(args, req.SiteID)
		q += ` AND d.site_id=$` + strconv.Itoa(len(args)) + `::uuid`
	}
	if reUUID.MatchString(strings.TrimSpace(req.DeviceID)) {
		if !s.deviceInScope(w, r, req.DeviceID) {
			return
		}
		args = append(args, req.DeviceID)
		q += ` AND d.id=$` + strconv.Itoa(len(args)) + `::uuid`
	}
	q += ` ORDER BY d.ip`

	rows, err := s.Store.DB.Query(r.Context(), q, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			s.internalErr(w, r, err)
			return
		}
		ids = append(ids, id)
	}

	var applied, skipped, createdTotal int
	var details []snmpPackApplyResult
	for _, id := range ids {
		res, err := s.applySNMPPackToDevice(r.Context(), id, community, interval)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if res.Class == "" || res.SkippedReason != "" {
			skipped++
			if len(details) < 80 {
				details = append(details, res)
			}
			continue
		}
		applied++
		createdTotal += res.Created
		if len(details) < 80 {
			details = append(details, res)
		}
	}

	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{
			Action: "network.snmp_packs_ensure", ObjectType: "network", ObjectID: "",
			Details: map[string]any{
				"devices": len(ids), "applied": applied, "skipped": skipped,
				"created_checks": createdTotal, "community": community,
			},
		}, nil
	})

	writeJSON(w, 200, map[string]any{
		"ok":             true,
		"devices":        len(ids),
		"applied":        applied,
		"skipped":        skipped,
		"created_checks": createdTotal,
		"community":      community,
		"results":        details,
	})
}
