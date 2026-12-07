package api

// handlers_wave8.go — Wave 8: mobile inventory audit compare + DataGuard Atlas helpers.

import (
	"net/http"
	"strings"
	"time"
)

// handleMobileInventoryCompare diffs barcode sets between two audits or time windows.
// Query: audit_a & audit_b (labels) OR from_a/to_a & from_b/to_b (dates).
func (s *Server) handleMobileInventoryCompare(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	auditA := strings.TrimSpace(r.URL.Query().Get("audit_a"))
	auditB := strings.TrimSpace(r.URL.Query().Get("audit_b"))
	fromA, toA := parseCompareWindow(r, "from_a", "to_a", 7)
	fromB, toB := parseCompareWindow(r, "from_b", "to_b", 0)

	setA, err := s.mobileScanBarcodeSet(r, tid, auditA, fromA, toA)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	setB, err := s.mobileScanBarcodeSet(r, tid, auditB, fromB, toB)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}

	onlyA, onlyB, both := diffStringSets(setA, setB)
	writeJSON(w, 200, map[string]any{
		"audit_a": auditA, "audit_b": auditB,
		"window_a": map[string]any{"from": fromA, "to": toA, "count": len(setA)},
		"window_b": map[string]any{"from": fromB, "to": toB, "count": len(setB)},
		"only_a":   onlyA,
		"only_b":   onlyB,
		"both":     both,
		"summary": map[string]any{
			"only_a": len(onlyA), "only_b": len(onlyB), "both": len(both),
		},
	})
}

func parseCompareWindow(r *http.Request, fromKey, toKey string, defaultDays int) (time.Time, time.Time) {
	now := time.Now().UTC()
	to := now
	from := now.Add(-time.Duration(defaultDays) * 24 * time.Hour)
	if v := strings.TrimSpace(r.URL.Query().Get(toKey)); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			to = t.UTC().Add(24*time.Hour - time.Second)
		}
	}
	if v := strings.TrimSpace(r.URL.Query().Get(fromKey)); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			from = t.UTC()
		}
	}
	if defaultDays == 0 && strings.TrimSpace(r.URL.Query().Get(fromKey)) == "" && strings.TrimSpace(r.URL.Query().Get(toKey)) == "" {
		// Empty B window → last 24h ending now when no audit label either.
		from = now.Add(-24 * time.Hour)
	}
	return from, to
}

func (s *Server) mobileScanBarcodeSet(r *http.Request, tid, auditLabel string, from, to time.Time) (map[string]struct{}, error) {
	q := `
		SELECT DISTINCT barcode FROM mobile_inventory_scans
		WHERE ($1='' OR tenant_id=$1::uuid)
		  AND created_at >= $2 AND created_at <= $3`
	args := []any{tid, from, to}
	if auditLabel != "" {
		q += ` AND audit_label=$4`
		args = append(args, auditLabel)
	}
	rows, err := s.Store.DB.Query(r.Context(), q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var b string
		if rows.Scan(&b) != nil || b == "" {
			continue
		}
		out[b] = struct{}{}
	}
	return out, rows.Err()
}

func diffStringSets(a, b map[string]struct{}) (onlyA, onlyB, both []string) {
	for k := range a {
		if _, ok := b[k]; ok {
			both = append(both, k)
		} else {
			onlyA = append(onlyA, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			onlyB = append(onlyB, k)
		}
	}
	if onlyA == nil {
		onlyA = []string{}
	}
	if onlyB == nil {
		onlyB = []string{}
	}
	if both == nil {
		both = []string{}
	}
	return onlyA, onlyB, both
}
