package api

// workers_syslog_trap_imap.go — background UDP/TCP listeners and IMAP email poller.
// Syslog: RFC 3164 / RFC 5424 light parser → syslog_events table.
// SNMP trap: minimal SNMPv1/v2c PDU decode → network_trap_events table.
// IMAP: TLS IMAP4rev1 email → HelpDesk ticket (source=email).

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"
)

// ─── Syslog Collector ─────────────────────────────────────────────────────────

// RunSyslogCollector starts a UDP listener (and optionally TCP) on addr.
// Messages are parsed (RFC 3164 light) and stored in syslog_events.
func (s *Server) RunSyslogCollector(ctx context.Context, addr string) {
	go func() {
		if err := s.syslogUDP(ctx, addr); err != nil && ctx.Err() == nil {
			slog.Error("syslog UDP listener", "addr", addr, "err", err)
		}
	}()
	go func() {
		if err := s.syslogTCP(ctx, addr); err != nil && ctx.Err() == nil {
			slog.Error("syslog TCP listener", "addr", addr, "err", err)
		}
	}()
	<-ctx.Done()
}

func (s *Server) syslogUDP(ctx context.Context, addr string) error {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	slog.Info("syslog UDP listening", "addr", addr)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	buf := make([]byte, 65536)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		msg := string(buf[:n])
		srcIP := ""
		if udpAddr, ok := src.(*net.UDPAddr); ok {
			srcIP = udpAddr.IP.String()
		}
		s.storeSyslog(ctx, srcIP, msg)
	}
}

func (s *Server) syslogTCP(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	slog.Info("syslog TCP listening", "addr", addr)
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.syslogTCPConn(ctx, conn)
	}
}

func (s *Server) syslogTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	srcIP := ""
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcIP = tcp.IP.String()
	}
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		s.storeSyslog(ctx, srcIP, sc.Text())
	}
}

// parseSyslog parses a minimal RFC 3164 or RFC 5424 syslog message.
// Returns facility, severity, hostname, app_name, msg_id, message.
func parseSyslog(raw string) (int, int, string, string, string, string) {
	raw = strings.TrimSpace(raw)
	facility, severity := 1, 6
	hostname, appName, msgID, message := "", "", "", raw

	// PRI field: <N>
	if len(raw) > 3 && raw[0] == '<' {
		end := strings.IndexByte(raw, '>')
		if end > 0 && end < 5 {
			var pri int
			fmt.Sscanf(raw[1:end], "%d", &pri)
			facility = pri >> 3
			severity = pri & 7
			raw = strings.TrimSpace(raw[end+1:])
		}
	}

	// RFC 5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID MSG
	// RFC 3164: TIMESTAMP HOSTNAME TAG: MSG
	fields := strings.Fields(raw)
	if len(fields) >= 6 {
		// Try RFC 5424: starts with "1 " then timestamp
		if fields[0] == "1" {
			if len(fields) > 2 {
				hostname = fields[2]
			}
			if len(fields) > 3 {
				appName = fields[3]
			}
			if len(fields) > 5 {
				msgID = fields[5]
			}
			if len(fields) > 6 {
				message = strings.Join(fields[6:], " ")
			}
			return facility, severity, hostname, appName, msgID, message
		}
		// RFC 3164: skip timestamp (3 fields), then HOSTNAME, then TAG, rest is message
		if len(fields) > 4 {
			hostname = fields[3]
			tag := strings.TrimSuffix(fields[4], ":")
			appName = tag
			message = strings.Join(fields[5:], " ")
		}
	}
	return facility, severity, hostname, appName, msgID, message
}

func (s *Server) storeSyslog(ctx context.Context, srcIP, raw string) {
	facility, severity, hostname, appName, msgID, message := parseSyslog(raw)
	if len(message) > 4096 {
		message = message[:4096]
	}
	_, err := s.Store.DB.Exec(ctx, `
		INSERT INTO syslog_events (source_ip, facility, severity, hostname, app_name, msg_id, message)
		VALUES (NULLIF($1,'')::inet, $2, $3, $4, $5, $6, $7)`,
		srcIP, facility, severity,
		trunc(hostname, 253), trunc(appName, 128), trunc(msgID, 64), message)
	if err != nil {
		slog.Debug("syslog store", "err", err)
	}
}

// ─── SNMP Trap Receiver ───────────────────────────────────────────────────────

// RunSNMPTrapReceiver listens for SNMPv1/v2c trap PDUs on UDP addr and stores them.
func (s *Server) RunSNMPTrapReceiver(ctx context.Context, addr string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		slog.Error("snmp trap UDP bind", "addr", addr, "err", err)
		return
	}
	defer conn.Close()
	slog.Info("snmp trap UDP listening", "addr", addr)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	buf := make([]byte, 65536)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		srcIP := ""
		if udpAddr, ok := src.(*net.UDPAddr); ok {
			srcIP = udpAddr.IP.String()
		}
		go s.decodeSNMPTrap(ctx, srcIP, pkt)
	}
}

// decodeSNMPTrap performs minimal BER decode of a SNMPv2c trap and stores it.
func (s *Server) decodeSNMPTrap(ctx context.Context, srcIP string, pkt []byte) {
	oid, payload := snmpTrapDecode(pkt)
	payloadJSON, _ := json.Marshal(payload)
	if payloadJSON == nil {
		payloadJSON = []byte("{}")
	}
	_, err := s.Store.DB.Exec(ctx, `
		INSERT INTO network_trap_events (source_ip, protocol, oid, payload)
		VALUES (NULLIF($1,'')::inet, 'snmp_trap', $2, $3::jsonb)`,
		srcIP, oid, payloadJSON)
	if err != nil {
		slog.Debug("snmp trap store", "err", err)
		return
	}
	var pl map[string]any
	_ = json.Unmarshal(payloadJSON, &pl)
	s.matchSNMPTrapAlerts(ctx, "", srcIP, oid, pl)
}

// snmpTrapDecode is a minimal SNMPv2c BER decoder for traps.
// Returns the enterprise OID string and a map of decoded varbind data.
func snmpTrapDecode(data []byte) (string, map[string]any) {
	result := map[string]any{"raw_len": len(data)}
	if len(data) < 10 {
		return "unknown", result
	}
	// Skip outer SEQUENCE and version/community.
	offset := 0
	if data[offset] != 0x30 {
		return "unknown", result
	}
	offset++ // SEQUENCE tag
	_, skip := berLength(data, offset)
	offset += skip

	// version INTEGER
	if offset < len(data) && data[offset] == 0x02 {
		offset++
		l, s := berLength(data, offset)
		offset += s + l
	}
	// community OCTET STRING
	if offset < len(data) && data[offset] == 0x04 {
		offset++
		l, s := berLength(data, offset)
		offset += s
		if offset+l <= len(data) {
			result["community"] = string(data[offset : offset+l])
			offset += l
		}
	}
	// PDU (trap = 0xa4 SNMPv1 or 0xa7 SNMPv2c)
	if offset >= len(data) {
		return "snmp_trap", result
	}
	pduTag := data[offset]
	result["pdu_type"] = fmt.Sprintf("0x%02x", pduTag)
	offset++
	_, skip = berLength(data, offset)
	offset += skip

	// For v2c traps: request-id, error-status, error-index, varbindlist.
	// For v1 traps: enterprise, agent-addr, generic-trap, specific-trap, time-stamp, varbindlist.
	oid := "1.3.6.1.6.3.1.1.4.1" // default: snmpTrapOID
	if pduTag == 0xa4 {
		// SNMPv1 Trap-PDU: enterprise OID first
		if offset < len(data) && data[offset] == 0x06 {
			offset++
			l, s := berLength(data, offset)
			offset += s
			if offset+l <= len(data) {
				oid = decodeOID(data[offset : offset+l])
				offset += l
			}
		}
	}
	result["oid"] = oid
	return oid, result
}

func berLength(data []byte, offset int) (int, int) {
	if offset >= len(data) {
		return 0, 1
	}
	b := data[offset]
	if b < 0x80 {
		return int(b), 1
	}
	n := int(b & 0x7f)
	if n == 0 || offset+1+n > len(data) {
		return 0, 1
	}
	v := 0
	for i := 0; i < n; i++ {
		v = v<<8 | int(data[offset+1+i])
	}
	return v, 1 + n
}

func decodeOID(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("%d.%d", data[0]/40, data[0]%40))
	v := 0
	for _, b := range data[1:] {
		v = v<<7 | int(b&0x7f)
		if b&0x80 == 0 {
			parts = append(parts, fmt.Sprintf("%d", v))
			v = 0
		}
	}
	return strings.Join(parts, ".")
}

// ─── IMAP Poller (HelpDesk email → ticket) ────────────────────────────────────

// RunIMAPPoller checks all enabled hd_mail_inboxes and creates tickets for new messages.
func (s *Server) RunIMAPPoller(ctx context.Context) (int, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, tenant_id::text, name, host, port, username, secret_enc, use_tls,
		       uid_next, poll_interval_sec,
		       COALESCE(default_category_id::text,''),
		       COALESCE(default_sla_policy_id::text,'')
		FROM hd_mail_inboxes
		WHERE enabled
		ORDER BY last_poll_at NULLS FIRST`)
	if err != nil {
		return 0, err
	}
	type imapInbox struct {
		ID, TenantID, Name, Host, Username string
		SecretEnc                          []byte
		Port, UIDNext, PollInterval        int
		UseTLS                             bool
		CategoryID, SLAPolicyID            string
	}
	var inboxes []imapInbox
	for rows.Next() {
		var in imapInbox
		if err := rows.Scan(&in.ID, &in.TenantID, &in.Name, &in.Host, &in.Port,
			&in.Username, &in.SecretEnc, &in.UseTLS, &in.UIDNext, &in.PollInterval,
			&in.CategoryID, &in.SLAPolicyID); err != nil {
			continue
		}
		inboxes = append(inboxes, in)
	}
	rows.Close()

	total := 0
	for _, in := range inboxes {
		password := ""
		if in.SecretEnc != nil && s.Box != nil {
			plain, err := s.Box.Open(in.SecretEnc, nil)
			if err == nil {
				password = string(plain)
			}
		}
		n, err := s.pollIMAPInbox(ctx, in.ID, in.TenantID, in.Host, in.Port, in.Username, password,
			in.UseTLS, in.UIDNext, in.CategoryID, in.SLAPolicyID)
		if err != nil {
			_, _ = s.Store.DB.Exec(ctx, `UPDATE hd_mail_inboxes SET last_error=$1, last_poll_at=now() WHERE id=$2::uuid`, err.Error(), in.ID)
			slog.Warn("imap poll", "inbox", in.Name, "err", err)
			continue
		}
		_, _ = s.Store.DB.Exec(ctx, `UPDATE hd_mail_inboxes SET last_error='', last_poll_at=now() WHERE id=$1::uuid`, in.ID)
		total += n
	}
	return total, nil
}

// pollIMAPInbox connects via IMAP4rev1 (TLS or plain), fetches unseen messages since uidNext,
// and creates HelpDesk tickets for each.
func (s *Server) pollIMAPInbox(ctx context.Context, inboxID, tenantID, host string, port int, username, password string, useTLS bool, uidNext int, categoryID, slaID string) (int, error) {
	addr := fmt.Sprintf("%s:%d", host, port)
	var conn net.Conn
	var err error
	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	defer dialCancel()
	d := net.Dialer{}
	if useTLS {
		tlsConn, e := tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: host})
		if e != nil {
			return 0, fmt.Errorf("imap TLS dial: %w", e)
		}
		conn = tlsConn
	} else {
		conn, err = d.DialContext(dialCtx, "tcp", addr)
		if err != nil {
			return 0, fmt.Errorf("imap dial: %w", err)
		}
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))

	r := bufio.NewReader(conn)
	// Read server greeting.
	_, _ = r.ReadString('\n')

	// LOGIN
	fmt.Fprintf(conn, "A1 LOGIN %q %q\r\n", username, password)
	resp, _ := r.ReadString('\n')
	if !strings.Contains(resp, "A1 OK") {
		return 0, fmt.Errorf("imap login failed: %s", strings.TrimSpace(resp))
	}

	// SELECT INBOX
	fmt.Fprintf(conn, "A2 SELECT INBOX\r\n")
	for {
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(line, "A2 ") {
			break
		}
	}

	// SEARCH UNSEEN UID > uidNext
	searchCmd := fmt.Sprintf("A3 UID SEARCH UNSEEN UID %d:*\r\n", uidNext+1)
	fmt.Fprint(conn, searchCmd)
	var uids []string
	for {
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(line, "* SEARCH") {
			parts := strings.Fields(line)
			if len(parts) > 2 {
				uids = parts[2:]
			}
		}
		if strings.HasPrefix(line, "A3 ") {
			break
		}
	}

	// Logout when no messages.
	if len(uids) == 0 {
		fmt.Fprint(conn, "A4 LOGOUT\r\n")
		return 0, nil
	}

	// Fetch each message header and create ticket.
	created := 0
	for _, uid := range uids {
		uid = strings.TrimSpace(uid)
		if uid == "" || uid == "*" {
			continue
		}
		fmt.Fprintf(conn, "A5 UID FETCH %s (BODY[HEADER.FIELDS (SUBJECT FROM DATE)])\r\n", uid)
		var headerLines []string
		var inLiteral bool
		for {
			line, _ := r.ReadString('\n')
			if strings.HasPrefix(line, "A5 ") {
				break
			}
			if strings.HasPrefix(line, "* ") && strings.Contains(line, "FETCH") {
				inLiteral = true
				continue
			}
			if inLiteral {
				if strings.TrimSpace(line) == ")" {
					inLiteral = false
					continue
				}
				headerLines = append(headerLines, strings.TrimRight(line, "\r\n"))
			}
		}

		subject, fromEmail := parseEmailHeaders(headerLines)
		if subject == "" {
			subject = "(brak tematu)"
		}

		// Dedup: skip if ticket with same subject from same sender exists in last 24h.
		var exists bool
		_ = s.Store.DB.QueryRow(ctx, `
			SELECT true FROM hd_tickets
			WHERE tenant_id=$1::uuid AND subject=$2 AND requester_email=$3
			  AND created_at > now() - interval '24 hours'`,
			tenantID, subject, fromEmail).Scan(&exists)
		if exists {
			continue
		}

		var catPtr, slaPtr *string
		if categoryID != "" {
			catPtr = &categoryID
		}
		if slaID != "" {
			slaPtr = &slaID
		}
		createdAt := time.Now()
		var ticketID string
		err := s.Store.DB.QueryRow(ctx, `
			INSERT INTO hd_tickets (tenant_id, subject, source, requester_email, category_id, sla_policy_id)
			VALUES ($1::uuid, $2, 'email', $3, $4, $5)
			RETURNING id::text`,
			tenantID, trunc(subject, 255), trunc(fromEmail, 255), catPtr, slaPtr).Scan(&ticketID)
		if err != nil {
			slog.Warn("imap ticket create", "uid", uid, "err", err)
			continue
		}
		if slaID != "" {
			if err := applySLADueDates(ctx, s.Store.DB, ticketID, slaID, createdAt); err != nil {
				slog.Warn("imap sla due dates", "ticket", ticketID, "err", err)
			}
		}
		created++
	}

	// Update uid_next to max seen.
	if len(uids) > 0 {
		maxUID := 0
		for _, u := range uids {
			var n int
			fmt.Sscanf(strings.TrimSpace(u), "%d", &n)
			if n > maxUID {
				maxUID = n
			}
		}
		if maxUID > 0 {
			_, _ = s.Store.DB.Exec(ctx, `UPDATE hd_mail_inboxes SET uid_next=$1 WHERE id=$2::uuid`, maxUID, inboxID)
		}
	}

	fmt.Fprint(conn, "A6 LOGOUT\r\n")
	return created, nil
}

func parseEmailHeaders(lines []string) (subject, from string) {
	for _, line := range lines {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "subject:") {
			subject = strings.TrimSpace(line[8:])
		} else if strings.HasPrefix(lower, "from:") {
			from = strings.TrimSpace(line[5:])
			// Extract email address if in "Name <email>" format.
			if idx := strings.Index(from, "<"); idx >= 0 {
				end := strings.Index(from, ">")
				if end > idx {
					from = from[idx+1 : end]
				}
			}
		}
	}
	return
}

// ─── Public wrappers called from main.go ──────────────────────────────────────

func (s *Server) RunServiceChangeDetection(ctx context.Context) int {
	return s.notifyServiceChanges(ctx)
}

func (s *Server) RunInventoryChangeAlerts(ctx context.Context) int {
	return s.notifyInventoryChanges(ctx)
}

