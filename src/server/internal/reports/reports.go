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
		rows, err = backupRows(ctx, db)
	case "network_uptime":
		rows, err = networkRows(ctx, db, tenantID)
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

func backupRows(ctx context.Context, db *pgxpool.Pool) ([][]string, error) {
	rows := [][]string{{"job_name", "last_status", "last_success_at", "rpo_minutes", "in_rpo"}}
	q, err := db.Query(ctx, `
		SELECT name, COALESCE(last_status,''), COALESCE(last_success_at::text,''), rpo_minutes::text,
			(last_success_at IS NOT NULL AND last_success_at > now() - make_interval(mins => rpo_minutes))::text
		FROM backup_jobs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var n, st, at, rpo, in string
		if err := q.Scan(&n, &st, &at, &rpo, &in); err != nil {
			return nil, err
		}
		rows = append(rows, []string{n, st, at, rpo, in})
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
