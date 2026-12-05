package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/nakivo"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
)

// nakivoClientForTenant builds a logged-in HTTP client for the tenant's Director connection.
func (s *Server) nakivoClientForTenant(ctx context.Context, tenantID string) (*nakivo.HTTPClient, string, error) {
	tid, err := s.Store.ResolveNakivoTenant(ctx, tenantID)
	if err != nil {
		return nil, "", err
	}
	var baseURL, user, fp string
	var secretEnc []byte
	err = s.Store.DB.QueryRow(ctx, `
		SELECT base_url, username, tls_fingerprint, secret_enc
		FROM nakivo_connections WHERE tenant_id=$1::uuid`, tid).Scan(&baseURL, &user, &fp, &secretEnc)
	if errors.Is(err, pgx.ErrNoRows) || len(secretEnc) == 0 {
		return nil, tid, fmt.Errorf("nakivo not configured for tenant")
	}
	if err != nil {
		return nil, tid, err
	}
	plain, err := s.openNakivoSecret(secretEnc, tid)
	if err != nil {
		return nil, tid, err
	}
	fpHex := strings.ReplaceAll(strings.ToLower(fp), ":", "")
	client := nakivo.NewHTTP(baseURL, user, string(plain), fpHex)
	loginCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.Login(loginCtx); err != nil {
		_, _ = s.Store.DB.Exec(ctx, `UPDATE nakivo_connections SET last_error=$1, last_poll_at=now() WHERE tenant_id=$2::uuid`, err.Error(), tid)
		return nil, tid, err
	}
	return client, tid, nil
}

func (s *Server) handleBackupRecoveryPoints(w http.ResponseWriter, r *http.Request) {
	jobID := chi.URLParam(r, "id")
	if !reUUID.MatchString(jobID) {
		writeErr(w, 404, "not_found", "Nie znaleziono joba.")
		return
	}
	var externalID, tenantID string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT external_id, COALESCE(tenant_id::text,'') FROM backup_jobs WHERE id=$1::uuid`, jobID).Scan(&externalID, &tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, 404, "not_found", "Nie znaleziono joba.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	client, _, err := s.nakivoClientForTenant(r.Context(), tenantID)
	if err != nil {
		writeErr(w, 409, "nakivo_not_configured", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	points, err := client.ListRecoveryPoints(ctx, externalID)
	if err != nil {
		writeErr(w, 502, "nakivo_points_failed", err.Error())
		return
	}
	list := make([]map[string]any, 0, len(points))
	for _, p := range points {
		list = append(list, map[string]any{
			"id": p.ID, "job_id": jobID, "external_job_id": p.JobID,
			"created_at": p.CreatedAt, "label": p.CreatedAt.Format("2006-01-02 15:04") + " · " + p.ID,
		})
	}
	writeJSON(w, 200, map[string]any{"points": list, "job_id": jobID})
}

// restoreWindowOpen reports whether now (Warsaw) is inside the plan's service window.
func restoreWindowOpen(windowDate, startHHMM, endHHMM string, now time.Time) bool {
	loc := warsaw()
	now = now.In(loc)
	day, err := time.ParseInLocation("2006-01-02", windowDate, loc)
	if err != nil {
		return false
	}
	if !reHHMM.MatchString(startHHMM) || !reHHMM.MatchString(endHHMM) {
		return false
	}
	sm := minutesOf(startHHMM)
	em := minutesOf(endHHMM)
	start := time.Date(day.Year(), day.Month(), day.Day(), sm/60, sm%60, 0, 0, loc)
	end := time.Date(day.Year(), day.Month(), day.Day(), em/60, em%60, 0, 0, loc)
	if !end.After(start) {
		end = end.Add(24 * time.Hour)
	}
	if now.Before(start) {
		return false
	}
	return !now.After(end)
}

// RunRestorePlans starts approved restore plans whose service window is open,
// then polls running Nakivo tasks to completion.
func (s *Server) RunRestorePlans(ctx context.Context) (int, error) {
	n := 0
	n += s.startDueRestorePlans(ctx)
	n += s.pollRunningRestorePlans(ctx)
	return n, nil
}

func (s *Server) startDueRestorePlans(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT r.id::text, r.job_id::text, j.external_id, COALESCE(j.tenant_id::text,''),
			r.recovery_point_ref, r.target, to_char(r.window_date,'YYYY-MM-DD'),
			to_char(r.window_start,'HH24:MI'), to_char(r.window_end,'HH24:MI')
		FROM restore_plans r JOIN backup_jobs j ON j.id=r.job_id
		WHERE r.status='approved'`)
	if err != nil {
		slog.Warn("restore due query", "err", err)
		return 0
	}
	defer rows.Close()
	now := time.Now()
	started := 0
	for rows.Next() {
		var id, jobID, externalID, tenantID, pointRef, winDate, winStart, winEnd string
		var target json.RawMessage
		if rows.Scan(&id, &jobID, &externalID, &tenantID, &pointRef, &target, &winDate, &winStart, &winEnd) != nil {
			continue
		}
		if !restoreWindowOpen(winDate, winStart, winEnd, now) {
			continue
		}
		client, _, err := s.nakivoClientForTenant(ctx, tenantID)
		if err != nil {
			_, _ = s.Store.DB.Exec(ctx, `
				UPDATE restore_plans SET status='failed', result=jsonb_build_object('error',$2)
				WHERE id=$1::uuid AND status='approved'`, id, err.Error())
			slog.Warn("restore start: nakivo client", "plan", id, "err", err)
			continue
		}
		var tgt map[string]any
		_ = json.Unmarshal(target, &tgt)
		reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		ref, err := client.StartRestore(reqCtx, nakivo.RestoreRequest{
			JobID: externalID, RecoveryPointID: pointRef, Target: tgt,
		})
		cancel()
		if err != nil {
			_, _ = s.Store.DB.Exec(ctx, `
				UPDATE restore_plans SET status='failed', result=jsonb_build_object('error',$2)
				WHERE id=$1::uuid AND status='approved'`, id, err.Error())
			slog.Warn("restore start failed", "plan", id, "err", err)
			continue
		}
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE restore_plans SET status='running', external_task_id=$2,
				result=jsonb_build_object('started_at', now(), 'task_id', $2)
			WHERE id=$1::uuid AND status='approved'`, id, ref.ID)
		started++
		slog.Info("restore started", "plan", id, "task", ref.ID)
	}
	return started
}

func (s *Server) pollRunningRestorePlans(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT r.id::text, COALESCE(r.external_task_id,''), COALESCE(j.tenant_id::text,'')
		FROM restore_plans r JOIN backup_jobs j ON j.id=r.job_id
		WHERE r.status='running' AND COALESCE(r.external_task_id,'') <> ''`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, taskID, tenantID string
		if rows.Scan(&id, &taskID, &tenantID) != nil {
			continue
		}
		client, _, err := s.nakivoClientForTenant(ctx, tenantID)
		if err != nil {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		st, err := client.GetTask(reqCtx, nakivo.TaskRef{ID: taskID})
		cancel()
		if err != nil {
			slog.Warn("restore poll", "plan", id, "err", err)
			continue
		}
		state := strings.ToLower(st.State)
		switch {
		case strings.Contains(state, "success") || state == "succeeded" || state == "completed" || state == "ok":
			_, _ = s.Store.DB.Exec(ctx, `
				UPDATE restore_plans SET status='succeeded',
					result=COALESCE(result,'{}'::jsonb) || jsonb_build_object('finished_at', now(), 'state', $2, 'message', $3)
				WHERE id=$1::uuid`, id, st.State, st.Message)
			n++
		case strings.Contains(state, "fail") || state == "error" || state == "failed" || state == "aborted" || state == "cancelled":
			_, _ = s.Store.DB.Exec(ctx, `
				UPDATE restore_plans SET status='failed',
					result=COALESCE(result,'{}'::jsonb) || jsonb_build_object('finished_at', now(), 'state', $2, 'message', $3)
				WHERE id=$1::uuid`, id, st.State, st.Message)
			n++
		}
	}
	return n
}

// notifyBackupRPO alerts on jobs outside RPO (deduped via alerts.details.notified).
func (s *Server) notifyBackupRPO(ctx context.Context) int {
	if s.Notify == nil {
		return 0
	}
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, COALESCE(tenant_id::text,''), name,
			COALESCE(EXTRACT(EPOCH FROM now()-last_success_at)::int/60, 999999), rpo_minutes
		FROM backup_jobs
		WHERE COALESCE(last_success_at > now() - make_interval(mins => rpo_minutes), false) = false`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, tid, name string
		var drift, rpo int
		if rows.Scan(&id, &tid, &name, &drift, &rpo) != nil {
			continue
		}
		title := fmt.Sprintf("Backup poza RPO: %s", name)
		det := map[string]any{"job_id": id, "drift_minutes": drift, "rpo_minutes": rpo, "notified": "1"}
		var existing string
		_ = s.Store.DB.QueryRow(ctx, `
			SELECT id::text FROM alerts
			WHERE kind='backup_rpo' AND status<>'closed' AND title=$1
			  AND created_at > now() - interval '12 hours' LIMIT 1`, title).Scan(&existing)
		if existing != "" {
			continue
		}
		if tid != "" {
			_, _ = s.Store.DB.Exec(ctx, `
				INSERT INTO alerts (tenant_id, kind, severity, title, details)
				VALUES ($1::uuid, 'backup_rpo', 'warning', $2, $3::jsonb)`, tid, title, mustJSONMap(det))
		}
		s.Notify.Send(ctx, notify.Event{
			Type: "backup_rpo", Severity: "warning", Title: title, TenantID: tid, Details: det, At: time.Now().UTC(),
		})
		s.dispatchAlertRules(ctx, "backup_rpo", tid, "warning", title, det)
		n++
	}
	return n
}
