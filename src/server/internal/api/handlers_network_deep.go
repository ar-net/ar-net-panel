package api

// handlers_network_deep.go — extended network modules: SNMP Traps, NetFlow aggregates,
// MIB store, Port Maps. All endpoints live under /api/v1/network/*.
// Tables: network_trap_events, network_netflow_agg, network_mibs, network_port_maps
// (migration 00038).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/mibparse"
)

// ─── SNMP Traps ──────────────────────────────────────────────────────────────

// handleNetworkTraps returns the most recent 200 trap events scoped to the
// current tenant. POST is provided so integration tests (or a future trap
// receiver sidecar) can ingest a synthetic event without real SNMP infra.
func (s *Server) handleNetworkTraps(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	oidLabels := s.mibOIDLabelMap(r.Context(), tid)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, COALESCE(tenant_id::text,''), COALESCE(site_id::text,''),
		       host(source_ip), protocol, oid, payload, created_at
		FROM network_trap_events
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var tenantID, siteID, srcIP, proto, oid string
		var payload []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &tenantID, &siteID, &srcIP, &proto, &oid, &payload, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var pl any = map[string]any{}
		_ = json.Unmarshal(payload, &pl)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "site_id": siteID,
			"source_ip": srcIP, "protocol": proto, "oid": oid,
			"oid_label": oidLabels[oid],
			"payload": pl, "created_at": createdAt,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"traps": list})
}

// mibOIDLabelMap flattens network_mibs.oid_tree into oid → name for trap enrichment.
func (s *Server) mibOIDLabelMap(ctx context.Context, tenantID string) map[string]string {
	out := map[string]string{}
	q, err := s.Store.DB.Query(ctx, `
		WITH RECURSIVE flat AS (
		  SELECT e->>'name' AS label, e->>'oid' AS oid, e->'children' AS children
		  FROM network_mibs m
		  CROSS JOIN LATERAL jsonb_array_elements(
		    CASE WHEN jsonb_typeof(m.oid_tree)='array' THEN m.oid_tree ELSE '[]'::jsonb END
		  ) e
		  WHERE ($1='' OR m.tenant_id=$1::uuid OR m.tenant_id IS NULL)
		  UNION ALL
		  SELECT c->>'name', c->>'oid', c->'children'
		  FROM flat f
		  CROSS JOIN LATERAL jsonb_array_elements(
		    CASE WHEN jsonb_typeof(f.children)='array' THEN f.children ELSE '[]'::jsonb END
		  ) c
		)
		SELECT oid, label FROM flat WHERE COALESCE(oid,'') <> '' LIMIT 20000`, tenantID)
	if err != nil {
		return out
	}
	defer q.Close()
	for q.Next() {
		var oid, label string
		if q.Scan(&oid, &label) != nil {
			continue
		}
		if oid == "" || label == "" {
			continue
		}
		if _, exists := out[oid]; !exists {
			out[oid] = label
		}
	}
	return out
}

// handleNetworkTrapIngest allows a test client (or future UDP receiver) to push
// a trap event into the panel store via JSON POST.
func (s *Server) handleNetworkTrapIngest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string         `json:"tenant_id"`
		SiteID   string         `json:"site_id"`
		SourceIP string         `json:"source_ip"`
		Protocol string         `json:"protocol"`
		OID      string         `json:"oid"`
		Payload  map[string]any `json:"payload"`
	}
	if !decode(w, r, &req) {
		return
	}
	// Validate source_ip when provided.
	if req.SourceIP != "" && net.ParseIP(req.SourceIP) == nil {
		writeErr(w, 400, "bad_ip", "source_ip musi być prawidłowym adresem IPv4/IPv6.")
		return
	}
	proto := req.Protocol
	if proto == "" {
		proto = "snmp_trap"
	}
	pl, _ := json.Marshal(req.Payload)
	if pl == nil {
		pl = []byte("{}")
	}

	var id int64
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO network_trap_events (tenant_id, site_id, source_ip, protocol, oid, payload)
		VALUES (
		  NULLIF($1,'')::uuid,
		  NULLIF($2,'')::uuid,
		  NULLIF($3,'')::inet,
		  $4, $5, $6::jsonb
		) RETURNING id`,
		req.TenantID, req.SiteID, req.SourceIP, proto,
		cleanText(req.OID, 256), pl,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	var payload map[string]any
	_ = json.Unmarshal(pl, &payload)
	s.matchSNMPTrapAlerts(r.Context(), req.TenantID, req.SourceIP, req.OID, payload)
	writeJSON(w, 201, map[string]any{"id": id})
}

// ─── NetFlow ─────────────────────────────────────────────────────────────────

// handleNetworkNetflow returns aggregated NetFlow records (day-level) for the
// tenant. Query params: site_id, days (default 7, max 90).
func (s *Server) handleNetworkNetflow(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	q := r.URL.Query()
	siteID := strings.TrimSpace(q.Get("site_id"))

	days := 7
	if d, err2 := parseInt(q.Get("days")); err2 == nil && d >= 1 && d <= 90 {
		days = d
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, COALESCE(tenant_id::text,''), COALESCE(site_id::text,''),
		       day, host(src_ip), host(dst_ip), proto, bytes_in, bytes_out, flows
		FROM network_netflow_agg
		WHERE ($1='' OR tenant_id=$1::uuid)
		  AND ($2='' OR site_id=$2::uuid)
		  AND day >= CURRENT_DATE - ($3::int - 1)
		ORDER BY day DESC, bytes_in + bytes_out DESC
		LIMIT 500`, tid, siteID, days)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var tenantID, siteIDOut, srcIP, dstIP string
		var day time.Time
		var proto int
		var bytesIn, bytesOut, flows int64
		if err := rows.Scan(&id, &tenantID, &siteIDOut, &day, &srcIP, &dstIP, &proto, &bytesIn, &bytesOut, &flows); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "site_id": siteIDOut,
			"day": day.Format("2006-01-02"), "src_ip": srcIP, "dst_ip": dstIP,
			"proto": proto, "bytes_in": bytesIn, "bytes_out": bytesOut, "flows": flows,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	v5Listen, v5On := "", false
	ipfixListen, ipfixOn := "", false
	sflowListen, sflowOn := "", false
	if s.Cfg != nil {
		if strings.TrimSpace(s.Cfg.NetFlowListen) != "" {
			v5On = true
			v5Listen = strings.TrimSpace(s.Cfg.NetFlowListen)
		}
		if strings.TrimSpace(s.Cfg.IPFIXListen) != "" {
			ipfixOn = true
			ipfixListen = strings.TrimSpace(s.Cfg.IPFIXListen)
		}
		if strings.TrimSpace(s.Cfg.SFlowListen) != "" {
			sflowOn = true
			sflowListen = strings.TrimSpace(s.Cfg.SFlowListen)
		}
	}
	writeJSON(w, 200, map[string]any{
		"records": list,
		"days":    days,
		"collector": map[string]any{
			"v5_enabled":    v5On,
			"listen":        v5Listen,
			"env":           "ARNET_NETFLOW_LISTEN",
			"tenant_env":    "ARNET_NETFLOW_TENANT",
			"ipfix_enabled": ipfixOn,
			"ipfix_listen":  ipfixListen,
			"ipfix_env":     "ARNET_IPFIX_LISTEN",
			"sflow_enabled": sflowOn,
			"sflow_listen":  sflowListen,
			"sflow_env":     "ARNET_SFLOW_LISTEN",
		},
		"note": "Kolektory UDP: NetFlow v5 (ARNET_NETFLOW_LISTEN), IPFIX v10 (ARNET_IPFIX_LISTEN), sFlow v5 (ARNET_SFLOW_LISTEN). Domyślny tenant: ARNET_NETFLOW_TENANT lub dopasowanie site CIDR.",
	})
}

// handleNetworkNetflowIngest upserts a day-level NetFlow aggregate row for the
// current tenant (collector / IPFIX sidecar). Counters add on key conflict.
func (s *Server) handleNetworkNetflowIngest(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	var req struct {
		TenantID string `json:"tenant_id"`
		SiteID   string `json:"site_id"`
		Day      string `json:"day"`
		SrcIP    string `json:"src_ip"`
		DstIP    string `json:"dst_ip"`
		Proto    int    `json:"proto"`
		BytesIn  int64  `json:"bytes_in"`
		BytesOut int64  `json:"bytes_out"`
		Flows    int64  `json:"flows"`
	}
	if !decode(w, r, &req) {
		return
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tid != "" {
		tenantID = tid
	}
	if req.SrcIP == "" || net.ParseIP(req.SrcIP) == nil {
		writeErr(w, 400, "bad_src_ip", "src_ip musi być prawidłowym adresem IPv4/IPv6.")
		return
	}
	if req.DstIP == "" || net.ParseIP(req.DstIP) == nil {
		writeErr(w, 400, "bad_dst_ip", "dst_ip musi być prawidłowym adresem IPv4/IPv6.")
		return
	}
	day := time.Now().UTC().Truncate(24 * time.Hour)
	if d := strings.TrimSpace(req.Day); d != "" {
		parsed, err := time.Parse("2006-01-02", d)
		if err != nil {
			writeErr(w, 400, "bad_day", "day musi być datą w formacie RRRR-MM-DD.")
			return
		}
		day = parsed
	}
	if req.BytesIn < 0 || req.BytesOut < 0 || req.Flows < 0 {
		writeErr(w, 400, "bad_counters", "bytes_in, bytes_out i flows nie mogą być ujemne.")
		return
	}

	var id int64
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO network_netflow_agg
		  (tenant_id, site_id, day, src_ip, dst_ip, proto, bytes_in, bytes_out, flows)
		VALUES (
		  NULLIF($1,'')::uuid,
		  NULLIF($2,'')::uuid,
		  $3::date,
		  $4::inet, $5::inet,
		  $6, $7, $8, $9
		)
		ON CONFLICT (tenant_id, site_id, day, src_ip, dst_ip, proto) DO UPDATE SET
		  bytes_in  = network_netflow_agg.bytes_in  + EXCLUDED.bytes_in,
		  bytes_out = network_netflow_agg.bytes_out + EXCLUDED.bytes_out,
		  flows     = network_netflow_agg.flows     + EXCLUDED.flows
		RETURNING id`,
		tenantID, strings.TrimSpace(req.SiteID), day.Format("2006-01-02"),
		req.SrcIP, req.DstIP, req.Proto, req.BytesIn, req.BytesOut, req.Flows,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

// ─── MIB store ───────────────────────────────────────────────────────────────

// handleNetworkMIBs returns all uploaded MIB descriptors for the tenant.
func (s *Server) handleNetworkMIBs(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, source_filename, oid_tree, created_at
		FROM network_mibs
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at DESC`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, name, srcFile string
		var oidTree []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &tenantID, &name, &srcFile, &oidTree, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var tree any = []any{}
		_ = json.Unmarshal(oidTree, &tree)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "name": name,
			"source_filename": srcFile, "oid_tree": tree, "created_at": createdAt,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	ifHints, err := s.loadSnmpIfDescrHints(r.Context(), tid)
	if err != nil {
		slog.Debug("mib ifDescr hints", "err", err)
		ifHints = nil
	}
	writeJSON(w, 200, map[string]any{
		"mibs": list,
		"if_descr_polls": ifHints,
		"note": "Przeglądarka MIB: import JSON (oid_tree), tekst SMIv2 (.mib/.txt, pole mib_text) lub upload multipart. Wskazówki ifDescr z ostatnich sond SNMP, gdy dostępne.",
	})
}

// loadSnmpIfDescrHints returns recent interface poll rows for IF-MIB ifDescr OID enrichment in the MIB UI.
func (s *Server) loadSnmpIfDescrHints(ctx context.Context, tenantID string) ([]map[string]any, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT DISTINCT ON (c.device_id, c.if_index)
		       c.if_index,
		       c.if_descr,
		       c.if_name,
		       COALESCE(NULLIF(d.hostname, ''), host(d.ip), '')
		FROM snmp_interface_counters c
		JOIN network_devices d ON d.id = c.device_id
		WHERE ($1 = '' OR d.tenant_id = $1::uuid)
		  AND c.sampled_at > now() - interval '7 days'
		  AND (c.if_descr <> '' OR c.if_name <> '')
		ORDER BY c.device_id, c.if_index, c.sampled_at DESC
		LIMIT 200`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var ifIndex int
		var ifDescr, ifName, deviceLabel string
		if err := rows.Scan(&ifIndex, &ifDescr, &ifName, &deviceLabel); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"if_index":     ifIndex,
			"if_descr":     ifDescr,
			"if_name":      ifName,
			"device_label": deviceLabel,
			"if_descr_oid": fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", ifIndex),
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

const maxMIBUpload = 8 << 20 // 8 MiB for .mib text uploads

// handleNetworkMIBCreate stores an uploaded MIB as JSON oid_tree and/or parses SMIv2 text.
// JSON: { name, source_filename?, oid_tree?, mib_text? }
// Raw body: text/plain or application/octet-stream MIB module text (?name= &optional source_filename=).
// Multipart: fields name, source_filename?, mib_text or file part.
func (s *Server) handleNetworkMIBCreate(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)

	name := cleanText(r.URL.Query().Get("name"), 120)
	sourceFilename := cleanText(r.URL.Query().Get("source_filename"), 200)
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tid != "" {
		tenantID = tid
	}

	var mibText string
	var oidTree any
	var parseErr error

	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case strings.HasPrefix(mediaType, "multipart/form-data"):
		if err := r.ParseMultipartForm(maxMIBUpload); err != nil {
			writeErr(w, 400, "bad_form", "Błąd parsowania formularza multipart.")
			return
		}
		if v := strings.TrimSpace(r.FormValue("name")); v != "" {
			name = cleanText(v, 120)
		}
		if v := strings.TrimSpace(r.FormValue("source_filename")); v != "" {
			sourceFilename = cleanText(v, 200)
		}
		if v := strings.TrimSpace(r.FormValue("tenant_id")); v != "" && tid == "" {
			tenantID = v
		}
		if v := strings.TrimSpace(r.FormValue("mib_text")); v != "" {
			mibText = v
		} else if fh, header, err := r.FormFile("file"); err == nil {
			defer fh.Close()
			raw, err := io.ReadAll(io.LimitReader(fh, maxMIBUpload))
			if err != nil {
				s.internalErr(w, r, err)
				return
			}
			mibText = string(raw)
			if sourceFilename == "" && header.Filename != "" {
				sourceFilename = cleanText(header.Filename, 200)
			}
		}
	case mediaType == "text/plain" || mediaType == "application/octet-stream" || strings.HasSuffix(mediaType, "text/mib"):
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMIBUpload))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "Zbyt duże żądanie.")
				return
			}
			writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
			return
		}
		mibText = string(raw)
	default:
		var req struct {
			TenantID       string `json:"tenant_id"`
			Name           string `json:"name"`
			SourceFilename string `json:"source_filename"`
			MIBText        string `json:"mib_text"`
			OIDTree        any    `json:"oid_tree"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.Name != "" {
			name = cleanText(req.Name, 120)
		}
		if req.SourceFilename != "" {
			sourceFilename = cleanText(req.SourceFilename, 200)
		}
		if req.TenantID != "" && tid == "" {
			tenantID = req.TenantID
		}
		mibText = req.MIBText
		oidTree = req.OIDTree
	}

	var treeJSON []byte
	if strings.TrimSpace(mibText) != "" {
		parsed, err := mibparse.Parse(mibText)
		if err != nil {
			writeErr(w, 400, "mib_parse_failed", err.Error())
			return
		}
		if name == "" {
			name = cleanText(parsed.ModuleName, 120)
		}
		treeJSON, parseErr = json.Marshal(parsed.Tree)
		if parseErr != nil {
			s.internalErr(w, r, parseErr)
			return
		}
	} else {
		treeJSON, _ = json.Marshal(oidTree)
		if treeJSON == nil || string(treeJSON) == "null" {
			treeJSON = []byte("[]")
		}
	}

	if name == "" {
		writeErr(w, 400, "name_required", "name jest wymagane.")
		return
	}

	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO network_mibs (tenant_id, name, source_filename, oid_tree)
		VALUES (NULLIF($1,'')::uuid, $2, $3, $4::jsonb)
		RETURNING id::text`,
		tenantID, name, sourceFilename, treeJSON,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// ─── Port Maps ───────────────────────────────────────────────────────────────

// handleNetworkPortMaps returns switch port mappings, optionally filtered by
// device_id query param.
func (s *Server) handleNetworkPortMaps(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))

	var rows pgx.Rows
	var err error
	if deviceID != "" {
		rows, err = s.Store.DB.Query(r.Context(), `
			SELECT p.id::text, COALESCE(p.device_id::text,''), p.if_index, p.if_name,
			       COALESCE(p.peer_device_id::text,''), p.peer_if_name, p.notes, p.updated_at,
			       COALESCE(d.hostname,'') AS dev_name, COALESCE(pd.hostname,'') AS peer_name
			FROM network_port_maps p
			LEFT JOIN network_devices d ON d.id=p.device_id
			LEFT JOIN network_devices pd ON pd.id=p.peer_device_id
			WHERE p.device_id=$1::uuid
			ORDER BY p.if_index`, deviceID)
	} else {
		rows, err = s.Store.DB.Query(r.Context(), `
			SELECT p.id::text, COALESCE(p.device_id::text,''), p.if_index, p.if_name,
			       COALESCE(p.peer_device_id::text,''), p.peer_if_name, p.notes, p.updated_at,
			       COALESCE(d.hostname,'') AS dev_name, COALESCE(pd.hostname,'') AS peer_name
			FROM network_port_maps p
			LEFT JOIN network_devices d ON d.id=p.device_id
			LEFT JOIN network_devices pd ON pd.id=p.peer_device_id
			ORDER BY p.device_id, p.if_index
			LIMIT 1000`)
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, devID, peerDevID, ifName, peerIfName, notes, devName, peerName string
		var ifIndex int
		var updatedAt time.Time
		if err := rows.Scan(&id, &devID, &ifIndex, &ifName, &peerDevID, &peerIfName, &notes, &updatedAt, &devName, &peerName); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "device_id": devID, "if_index": ifIndex, "if_name": ifName,
			"peer_device_id": peerDevID, "peer_if_name": peerIfName, "notes": notes,
			"updated_at": updatedAt, "device_name": devName, "peer_device_name": peerName,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	s.attachPortTrafficRates(r.Context(), list)
	writeJSON(w, 200, map[string]any{"port_maps": list})
}

// handleNetworkPortMapUpsert creates or replaces a port map entry.
// Body: { device_id, if_index, if_name, peer_device_id, peer_if_name, notes }
func (s *Server) handleNetworkPortMapUpsert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID    string `json:"device_id"`
		IfIndex     int    `json:"if_index"`
		IfName      string `json:"if_name"`
		PeerDevID   string `json:"peer_device_id"`
		PeerIfName  string `json:"peer_if_name"`
		Notes       string `json:"notes"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.DeviceID == "" {
		writeErr(w, 400, "device_id_required", "device_id jest wymagane.")
		return
	}

	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO network_port_maps (device_id, if_index, if_name, peer_device_id, peer_if_name, notes, updated_at)
		VALUES ($1::uuid, $2, $3, NULLIF($4,'')::uuid, $5, $6, now())
		ON CONFLICT (device_id, if_index) DO UPDATE
		  SET if_name=EXCLUDED.if_name, peer_device_id=EXCLUDED.peer_device_id,
		      peer_if_name=EXCLUDED.peer_if_name, notes=EXCLUDED.notes, updated_at=now()
		RETURNING id::text`,
		req.DeviceID, req.IfIndex, cleanText(req.IfName, 80), req.PeerDevID,
		cleanText(req.PeerIfName, 80), cleanText(req.Notes, 500),
	).Scan(&id)
	if err != nil {
		// No unique constraint exists yet — fall through to plain INSERT.
		err2 := s.Store.DB.QueryRow(r.Context(), `
			INSERT INTO network_port_maps (device_id, if_index, if_name, peer_device_id, peer_if_name, notes, updated_at)
			VALUES ($1::uuid, $2, $3, NULLIF($4,'')::uuid, $5, $6, now())
			RETURNING id::text`,
			req.DeviceID, req.IfIndex, cleanText(req.IfName, 80), req.PeerDevID,
			cleanText(req.PeerIfName, 80), cleanText(req.Notes, 500),
		).Scan(&id)
		if err2 != nil {
			s.internalErr(w, r, err2)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

// parseInt parses a decimal string; returns error on empty or non-integer.
func parseInt(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}
