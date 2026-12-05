// Package reports builds CSV (and simple text-PDF) compliance reports.
package reports

import (
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Build writes a report file under outDir and returns its path.
func Build(ctx context.Context, db *pgxpool.Pool, outDir, kind, format, tenantID string) (string, error) {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return "", err
	}
	tid := tenantID
	if len(tid) < 8 {
		tid = "default0"
	}
	name := fmt.Sprintf("%s-%s-%s.%s", kind, tid[:8], time.Now().UTC().Format("20060102T150405"), format)
	path := filepath.Join(outDir, name)
	var rows [][]string
	var err error
	switch kind {
	case "patch_compliance":
		rows, err = patchRows(ctx, db, tenantID)
	case "backup_rpo":
		rows, err = backupRows(ctx, db, tenantID)
	case "network_uptime":
		rows, err = networkRows(ctx, db, tenantID)
	case "license_compliance":
		rows, err = licenseRows(ctx, db, tenantID)
	case "agent_outdated":
		rows, err = agentOutdatedRows(ctx, db, tenantID)
	case "security_summary":
		rows, err = securityRows(ctx, db, tenantID)
	case "inventory_changes":
		rows, err = inventoryChangeRows(ctx, db, tenantID)
	case "usb_events":
		rows, err = usbEventRows(ctx, db, tenantID)
	case "visited_websites":
		rows, err = visitedWebsiteRows(ctx, db, tenantID)
	case "app_usage":
		rows, err = appUsageRows(ctx, db, tenantID)
	case "work_time":
		rows, err = workTimeRows(ctx, db, tenantID)
	case "print_audit":
		rows, err = printAuditRows(ctx, db, tenantID)
	case "email_headers":
		rows, err = emailHeaderRows(ctx, db, tenantID)
	case "productivity_summary":
		rows, err = productivitySummaryRows(ctx, db, tenantID)
	case "usb_file_audit":
		rows, err = usbFileAuditRows(ctx, db, tenantID)
	default:
		return "", fmt.Errorf("unknown report kind %q", kind)
	}
	if err != nil {
		return "", err
	}
	if format == "pdf" {
		return path, writeSimplePDF(path, kind, rows)
	}
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.WriteAll(rows)
	w.Flush()
	return path, w.Error()
}

func patchRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"hostname", "agent_version", "kb", "title", "severity", "installed", "detected_at"}}
	q, err := db.Query(ctx, `
		SELECT a.hostname, COALESCE(a.agent_version,''), p.kb, p.title, p.severity, p.installed::text, p.detected_at::text
		FROM patch_status p
		JOIN agents a ON a.id=p.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid) AND a.status<>'revoked'
		ORDER BY a.hostname, p.kb`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var host, ver, kb, title, sev, inst, at string
		if err := q.Scan(&host, &ver, &kb, &title, &sev, &inst, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{host, ver, kb, title, sev, inst, at})
	}
	return rows, q.Err()
}

func backupRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"tenant", "job_name", "last_status", "last_success_at", "rpo_minutes", "in_rpo"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), j.name, COALESCE(j.last_status,''), COALESCE(j.last_success_at::text,''), j.rpo_minutes::text,
			(j.last_success_at IS NOT NULL AND j.last_success_at > now() - make_interval(mins => j.rpo_minutes))::text
		FROM backup_jobs j
		LEFT JOIN tenants t ON t.id=j.tenant_id
		WHERE ($1='' OR j.tenant_id=$1::uuid)
		ORDER BY t.name, j.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, n, st, at, rpo, in string
		if err := q.Scan(&tenant, &n, &st, &at, &rpo, &in); err != nil {
			return nil, err
		}
		rows = append(rows, []string{tenant, n, st, at, rpo, in})
	}
	return rows, q.Err()
}

func networkRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"site", "ip", "hostname", "status", "last_seen"}}
	q, err := db.Query(ctx, `
		SELECT s.name, host(d.ip), d.hostname, d.status, COALESCE(d.last_seen_at::text,'')
		FROM network_devices d JOIN network_sites s ON s.id=d.site_id
		WHERE ($1='' OR s.tenant_id=$1::uuid) ORDER BY s.name, d.ip`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var site, ip, host, st, at string
		if err := q.Scan(&site, &ip, &host, &st, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{site, ip, host, st, at})
	}
	return rows, q.Err()
}

func licenseRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"tenant", "license", "pattern", "seats", "enabled"}}
	q, err := db.Query(ctx, `
		SELECT t.name, l.name, l.product_pattern, l.seats::text, l.enabled::text
		FROM software_licenses l JOIN tenants t ON t.id=l.tenant_id
		WHERE ($1='' OR l.tenant_id=$1::uuid) ORDER BY t.name, l.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, name, pattern, seats, en string
		if err := q.Scan(&tenant, &name, &pattern, &seats, &en); err != nil {
			return nil, err
		}
		rows = append(rows, []string{tenant, name, pattern, seats, en})
	}
	return rows, q.Err()
}

func agentOutdatedRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"tenant", "hostname", "agent_version", "status", "last_heartbeat"}}
	latest := ""
	_ = db.QueryRow(ctx, `SELECT COALESCE(MAX(agent_version),'') FROM agents WHERE status<>'revoked'`).Scan(&latest)
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), a.hostname, COALESCE(a.agent_version,''), a.status,
			COALESCE(a.last_heartbeat_at::text,'')
		FROM agents a LEFT JOIN tenants t ON t.id=a.tenant_id
		WHERE a.status<>'revoked' AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY t.name, a.hostname`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, host, ver, st, hb string
		if err := q.Scan(&tenant, &host, &ver, &st, &hb); err != nil {
			return nil, err
		}
		if latest != "" && ver != "" && compareVer(ver, latest) < 0 {
			rows = append(rows, []string{tenant, host, ver, st, hb})
		}
	}
	if len(rows) == 1 {
		rows = append(rows, []string{"—", "(brak outdated)", latest, "", ""})
	}
	return rows, q.Err()
}

func securityRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"time", "hostname", "event_id", "account", "ip", "status"}}
	q, err := db.Query(ctx, `
		SELECT e.time_created::text, a.hostname, e.event_id::text,
			COALESCE(e.details->>'TargetUserName', e.details->>'account', ''),
			COALESCE(e.details->>'IpAddress', ''),
			CASE WHEN e.event_id=4625 THEN 'failed' WHEN e.event_id=4624 THEN 'success' ELSE e.event_id::text END
		FROM security_events e JOIN agents a ON a.id=e.agent_id
		WHERE e.event_id IN (4624,4625) AND e.time_created > now() - interval '7 days'
		  AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY e.time_created DESC LIMIT 5000`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, eid, acct, ip, st string
		if err := q.Scan(&at, &host, &eid, &acct, &ip, &st); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, eid, acct, ip, st})
	}
	return rows, q.Err()
}

func inventoryChangeRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"time", "hostname", "category", "change", "item", "summary"}}
	q, err := db.Query(ctx, `
		SELECT c.observed_at::text, a.hostname, c.category, c.change_type, c.item_key, COALESCE(c.summary,'')
		FROM inventory_changes c JOIN agents a ON a.id=c.agent_id
		WHERE c.observed_at > now() - interval '30 days'
		  AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY c.observed_at DESC LIMIT 5000`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, cat, ch, item, sum string
		if err := q.Scan(&at, &host, &cat, &ch, &item, &sum); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, cat, ch, item, sum})
	}
	return rows, q.Err()
}

func usbEventRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"time", "hostname", "device", "class", "action"}}
	q, err := db.Query(ctx, `
		SELECT e.observed_at::text, COALESCE(a.hostname,'—'),
			COALESCE(NULLIF(e.device_name,''), e.device_id), e.device_class, e.action
		FROM usb_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at > now() - interval '30 days'
		  AND ($1='' OR e.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		ORDER BY e.observed_at DESC LIMIT 5000`, tenantID)
	if err != nil {
		// table may not exist yet on old DBs — return header only
		if strings.Contains(err.Error(), "usb_events") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, dev, cls, act string
		if err := q.Scan(&at, &host, &dev, &cls, &act); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, dev, cls, act})
	}
	return rows, q.Err()
}

func visitedWebsiteRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"day", "hostname", "account", "host", "visits", "active_seconds"}}
	q, err := db.Query(ctx, `
		SELECT w.day::text, COALESCE(a.hostname,'—'), w.account, w.host, w.visits::text, w.active_seconds::text
		FROM activity_websites w LEFT JOIN agents a ON a.id=w.agent_id
		WHERE w.day > (CURRENT_DATE - 30) AND ($1='' OR w.tenant_id=$1::uuid)
		ORDER BY w.day DESC, w.visits DESC LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "activity_websites") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var day, host, acct, site, visits, sec string
		if err := q.Scan(&day, &host, &acct, &site, &visits, &sec); err != nil {
			return nil, err
		}
		rows = append(rows, []string{day, host, acct, site, visits, sec})
	}
	return rows, q.Err()
}

func appUsageRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"day", "hostname", "account", "exe", "active_ms", "running_ms"}}
	q, err := db.Query(ctx, `
		SELECT u.day::text, COALESCE(a.hostname,'—'), u.account, u.exe_name, u.active_ms::text, u.running_ms::text
		FROM activity_app_usage u LEFT JOIN agents a ON a.id=u.agent_id
		WHERE u.day > (CURRENT_DATE - 30) AND ($1='' OR u.tenant_id=$1::uuid)
		ORDER BY u.day DESC, u.active_ms DESC LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "activity_app_usage") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var day, host, acct, exe, act, run string
		if err := q.Scan(&day, &host, &acct, &exe, &act, &run); err != nil {
			return nil, err
		}
		rows = append(rows, []string{day, host, acct, exe, act, run})
	}
	return rows, q.Err()
}

func workTimeRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"started_at", "ended_at", "hostname", "account", "active_seconds", "idle_seconds"}}
	q, err := db.Query(ctx, `
		SELECT s.started_at::text, s.ended_at::text, COALESCE(a.hostname,'—'), s.account,
			s.active_seconds::text, s.idle_seconds::text
		FROM activity_sessions s LEFT JOIN agents a ON a.id=s.agent_id
		WHERE s.started_at > now() - interval '30 days' AND ($1='' OR s.tenant_id=$1::uuid)
		ORDER BY s.started_at DESC LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "activity_sessions") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var start, end, host, acct, act, idle string
		if err := q.Scan(&start, &end, &host, &acct, &act, &idle); err != nil {
			return nil, err
		}
		rows = append(rows, []string{start, end, host, acct, act, idle})
	}
	return rows, q.Err()
}

func printAuditRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"time", "hostname", "account", "printer", "document", "pages", "est_cost"}}
	q, err := db.Query(ctx, `
		SELECT p.observed_at::text, COALESCE(a.hostname,'—'), p.account, p.printer, p.document_name, p.pages::text,
			ROUND(p.pages * COALESCE((
				SELECT print_cost_per_page FROM activity_policies ap WHERE ap.tenant_id=p.tenant_id LIMIT 1
			), 0.05), 4)::text
		FROM activity_prints p LEFT JOIN agents a ON a.id=p.agent_id
		WHERE p.observed_at > now() - interval '30 days' AND ($1='' OR p.tenant_id=$1::uuid)
		ORDER BY p.observed_at DESC LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "activity_prints") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, acct, printer, doc, pages, cost string
		if err := q.Scan(&at, &host, &acct, &printer, &doc, &pages, &cost); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, acct, printer, doc, pages, cost})
	}
	return rows, q.Err()
}

func emailHeaderRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"time", "hostname", "account", "direction", "from", "to", "subject"}}
	q, err := db.Query(ctx, `
		SELECT e.observed_at::text, COALESCE(a.hostname,'—'), e.account, e.direction,
			e.mail_from, e.mail_to, e.subject
		FROM activity_emails e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at > now() - interval '30 days' AND ($1='' OR e.tenant_id=$1::uuid)
		ORDER BY e.observed_at DESC LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "activity_emails") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, acct, dir, from, to, subj string
		if err := q.Scan(&at, &host, &acct, &dir, &from, &to, &subj); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, acct, dir, from, to, subj})
	}
	return rows, q.Err()
}

func productivitySummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"kind", "pattern", "category", "level"}}
	q, err := db.Query(ctx, `
		SELECT r.kind, r.pattern, c.name, c.level
		FROM productivity_rules r JOIN productivity_categories c ON c.id=r.category_id
		WHERE ($1='' OR r.tenant_id=$1::uuid)
		ORDER BY c.level, c.name, r.pattern LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "productivity_") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var kind, pattern, cat, level string
		if err := q.Scan(&kind, &pattern, &cat, &level); err != nil {
			return nil, err
		}
		rows = append(rows, []string{kind, pattern, cat, level})
	}
	return rows, q.Err()
}

func usbFileAuditRows(ctx context.Context, db *pgxpool.Pool, tenantID string) ([][]string, error) {
	rows := [][]string{{"time", "hostname", "device", "operation", "path", "bytes", "account"}}
	q, err := db.Query(ctx, `
		SELECT e.observed_at::text, COALESCE(a.hostname,'—'), e.device_id, e.operation, e.path, e.bytes::text, e.account
		FROM usb_file_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at > now() - interval '30 days' AND ($1='' OR e.tenant_id=$1::uuid)
		ORDER BY e.observed_at DESC LIMIT 5000`, tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "usb_file_events") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, dev, op, path, bytes, acct string
		if err := q.Scan(&at, &host, &dev, &op, &path, &bytes, &acct); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, dev, op, path, bytes, acct})
	}
	return rows, q.Err()
}

func compareVer(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscanf(pa[i], "%d", &x)
		}
		if i < len(pb) {
			fmt.Sscanf(pb[i], "%d", &y)
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

func writeSimplePDF(path, title string, rows [][]string) error {
	var b strings.Builder
	b.WriteString(title + "\n")
	for _, r := range rows {
		b.WriteString(strings.Join(r, " | "))
		b.WriteByte('\n')
		if b.Len() > 40_000 {
			break
		}
	}
	content := b.String()
	stream := "BT /F1 8 Tf 40 800 Td 12 TL (" + pdfEscape(content) + ") Tj ET"
	objs := []string{
		"1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n",
		"2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n",
		"3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources<< /Font<< /F1 5 0 R >> >> >>endobj\n",
		fmt.Sprintf("4 0 obj<< /Length %d >>stream\n%s\nendstream endobj\n", len(stream), stream),
		"5 0 obj<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>endobj\n",
	}
	var out strings.Builder
	out.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i, o := range objs {
		offsets[i+1] = out.Len()
		out.WriteString(o)
	}
	xref := out.Len()
	out.WriteString(fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objs)+1))
	for i := 1; i <= len(objs); i++ {
		out.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	out.WriteString(fmt.Sprintf("trailer<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref))
	return os.WriteFile(path, []byte(out.String()), 0o640)
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", ") Tj T* (")
	return s
}
