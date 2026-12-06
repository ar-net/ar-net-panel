package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"
)

// RunDataRetention purges old Activity / screenshots / alerts / audit per panel_options.maintenance.
func (s *Server) RunDataRetention(ctx context.Context) (int, error) {
	var raw []byte
	err := s.Store.DB.QueryRow(ctx, `SELECT data FROM panel_options WHERE id=1`).Scan(&raw)
	if err != nil || len(raw) == 0 {
		return 0, nil
	}
	var opts map[string]any
	if json.Unmarshal(raw, &opts) != nil {
		return 0, nil
	}
	m, _ := opts["maintenance"].(map[string]any)
	if m == nil {
		return 0, nil
	}
	actDays := intFromAny(m["retain_activity_days"], 90)
	shotDays := intFromAny(m["retain_screenshots_days"], 30)
	alertDays := intFromAny(m["retain_alerts_days"], 180)
	auditDays := intFromAny(m["retain_audit_days"], 365)
	n := 0
	if actDays > 0 {
		tag, err := s.Store.DB.Exec(ctx, `
			DELETE FROM activity_sessions WHERE started_at < now() - ($1::text || ' days')::interval`, actDays)
		if err == nil {
			n += int(tag.RowsAffected())
		}
		_, _ = s.Store.DB.Exec(ctx, `DELETE FROM activity_app_usage WHERE day < current_date - $1::int`, actDays)
		_, _ = s.Store.DB.Exec(ctx, `DELETE FROM activity_websites WHERE day < current_date - $1::int`, actDays)
		_, _ = s.Store.DB.Exec(ctx, `DELETE FROM activity_website_pages WHERE day < current_date - $1::int`, actDays)
		_, _ = s.Store.DB.Exec(ctx, `DELETE FROM activity_bandwidth WHERE day < current_date - $1::int`, actDays)
	}
	if shotDays > 0 {
		tag, err := s.Store.DB.Exec(ctx, `
			DELETE FROM activity_screenshots WHERE taken_at < now() - ($1::text || ' days')::interval`, shotDays)
		if err == nil {
			n += int(tag.RowsAffected())
		}
	}
	if alertDays > 0 {
		tag, err := s.Store.DB.Exec(ctx, `
			DELETE FROM alerts WHERE created_at < now() - ($1::text || ' days')::interval AND status='closed'`, alertDays)
		if err == nil {
			n += int(tag.RowsAffected())
		}
	}
	if auditDays > 0 {
		tag, err := s.Store.DB.Exec(ctx, `
			DELETE FROM audit_log WHERE created_at < now() - ($1::text || ' days')::interval`, auditDays)
		if err == nil {
			n += int(tag.RowsAffected())
		}
	}
	return n, nil
}

func intFromAny(v any, def int) int {
	switch t := v.(type) {
	case float64:
		if t > 0 {
			return int(t)
		}
	case int:
		if t > 0 {
			return t
		}
	case json.Number:
		i, err := t.Int64()
		if err == nil && i > 0 {
			return int(i)
		}
	}
	return def
}

// StartRetentionLoop runs daily retention cleanup.
func (s *Server) StartRetentionLoop(ctx context.Context) {
	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		time.Sleep(2 * time.Minute)
		run := func() {
			n, err := s.RunDataRetention(ctx)
			if err != nil {
				slog.Error("data retention", "err", err)
			} else if n > 0 {
				slog.Info("data retention purged rows", "count", n)
			}
		}
		run()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}()
}
