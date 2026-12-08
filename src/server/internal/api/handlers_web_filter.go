package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/webfilter"
)

const certPLSuggestURL = webfilter.CertPLExampleURL

func (s *Server) handleWebFilterLists(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, COALESCE(branch_id::text,''), name, list_type, action, enabled,
			patterns_text, external_url,
			last_fetched_at, last_fetch_status, last_fetch_error, etag, content_hash,
			pattern_count, schedule_enabled, schedule_days, schedule_start_min, schedule_end_min,
			created_at, updated_at
		FROM activity_web_filter_lists
		WHERE ($1='' OR tenant_id=$1::uuid)
		  AND ($2='' OR branch_id IS NULL OR branch_id=$2::uuid)
		ORDER BY tenant_id,
			CASE WHEN action='allow' THEN 0 ELSE 1 END,
			CASE WHEN lower(list_type)='static' THEN 0 ELSE 1 END,
			CASE WHEN branch_id IS NOT NULL THEN 0 ELSE 1 END,
			name
		LIMIT 200`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	list := []map[string]any{}
	for rows.Next() {
		m, err := scanWebFilterList(rows)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, m)
	}
	writeJSON(w, 200, map[string]any{
		"lists":             list,
		"cert_pl_example":   certPLSuggestURL,
		"max_fetch_bytes":   webfilter.MaxFetchBytes,
		"max_patterns_list": webfilter.MaxPatternsPerList,
	})
}

type webFilterListRow interface {
	Scan(dest ...any) error
}

func scanWebFilterList(row webFilterListRow) (map[string]any, error) {
	var id, tenantID, branchID, name, listType, action, patterns, extURL string
	var fetchStatus, fetchErr, etag, hash, days string
	var enabled, schedEnabled bool
	var patternCount, startMin, endMin int
	var fetched *time.Time
	var created, updated time.Time
	if err := row.Scan(&id, &tenantID, &branchID, &name, &listType, &action, &enabled,
		&patterns, &extURL, &fetched, &fetchStatus, &fetchErr, &etag, &hash,
		&patternCount, &schedEnabled, &days, &startMin, &endMin, &created, &updated); err != nil {
		return nil, err
	}
	m := map[string]any{
		"id": id, "tenant_id": tenantID, "branch_id": branchID,
		"name": name, "list_type": listType, "action": action, "enabled": enabled,
		"patterns_text": patterns, "external_url": extURL,
		"last_fetch_status": fetchStatus, "last_fetch_error": fetchErr,
		"etag": etag, "content_hash": hash, "pattern_count": patternCount,
		"schedule_enabled": schedEnabled, "schedule_days": days,
		"schedule_start_min": startMin, "schedule_end_min": endMin,
		"created_at": created, "updated_at": updated,
	}
	if fetched != nil {
		m["last_fetched_at"] = *fetched
	} else {
		m["last_fetched_at"] = nil
	}
	return m, nil
}

type webFilterUpsert struct {
	TenantID         string `json:"tenant_id"`
	BranchID         string `json:"branch_id"`
	Name             string `json:"name"`
	ListType         string `json:"list_type"`
	Action           string `json:"action"`
	Enabled          *bool  `json:"enabled"`
	PatternsText     string `json:"patterns_text"`
	ExternalURL      string `json:"external_url"`
	ScheduleEnabled  bool   `json:"schedule_enabled"`
	ScheduleDays     string `json:"schedule_days"`
	ScheduleStartMin int    `json:"schedule_start_min"`
	ScheduleEndMin   int    `json:"schedule_end_min"`
	TOTPCode         string `json:"totp_code"`
}

func normalizeWebFilterUpsert(req *webFilterUpsert) error {
	req.Name = strings.TrimSpace(req.Name)
	req.ListType = strings.ToLower(strings.TrimSpace(req.ListType))
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	req.ExternalURL = strings.TrimSpace(req.ExternalURL)
	req.ScheduleDays = strings.TrimSpace(req.ScheduleDays)
	if req.Name == "" {
		return errBad("name wymagane")
	}
	if req.ListType != "static" && req.ListType != "dynamic" {
		return errBad("list_type musi być static|dynamic")
	}
	if req.Action != "allow" {
		req.Action = "block"
	}
	if req.ListType == "dynamic" {
		if err := webfilter.ValidateExternalURL(req.ExternalURL); err != nil {
			return errBad(err.Error())
		}
	}
	if req.ScheduleDays == "" {
		req.ScheduleDays = "1,2,3,4,5,6,7"
	}
	if req.ScheduleStartMin < 0 || req.ScheduleStartMin > 1439 {
		req.ScheduleStartMin = 0
	}
	if req.ScheduleEndMin < 1 || req.ScheduleEndMin > 1440 {
		req.ScheduleEndMin = 1440
	}
	// Cap static body size (~same as Ar-Net file cap).
	if len(req.PatternsText) > webfilter.MaxFetchBytes {
		req.PatternsText = req.PatternsText[:webfilter.MaxFetchBytes]
	}
	return nil
}

type badReqError struct{ msg string }

func (e badReqError) Error() string { return e.msg }
func errBad(msg string) error       { return badReqError{msg: msg} }

func (s *Server) handleWebFilterListCreate(w http.ResponseWriter, r *http.Request) {
	var req webFilterUpsert
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, bid := requestScope(r)
	if tid != "" {
		req.TenantID = tid
		if bid != "" {
			req.BranchID = bid
		}
	}
	if req.TenantID == "" {
		writeErr(w, 400, "bad_request", "tenant_id wymagany")
		return
	}
	if err := normalizeWebFilterUpsert(&req); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	patternCount := 0
	if req.ListType == "static" {
		patternCount = len(webfilter.ParsePatternsText(req.PatternsText))
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO activity_web_filter_lists (
				tenant_id, branch_id, name, list_type, action, enabled, patterns_text, external_url,
				pattern_count, schedule_enabled, schedule_days, schedule_start_min, schedule_end_min, updated_at)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now())
			RETURNING id::text`,
			req.TenantID, req.BranchID, req.Name, req.ListType, req.Action, enabled,
			req.PatternsText, req.ExternalURL, patternCount,
			req.ScheduleEnabled, req.ScheduleDays, req.ScheduleStartMin, req.ScheduleEndMin,
		).Scan(&id)
		return audit.Entry{Action: "activity.web_filter_create", ObjectType: "activity_web_filter_list", ObjectID: id,
			Details: map[string]any{"name": req.Name, "list_type": req.ListType, "action": req.Action}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	// Kick an immediate fetch for dynamic lists (best-effort).
	if req.ListType == "dynamic" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			_, _ = s.fetchWebFilterList(ctx, id, true)
		}()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleWebFilterListUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req webFilterUpsert
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if err := normalizeWebFilterUpsert(&req); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	patternCount := 0
	if req.ListType == "static" {
		patternCount = len(webfilter.ParsePatternsText(req.PatternsText))
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			UPDATE activity_web_filter_lists SET
				name=$2, list_type=$3, action=$4, enabled=$5,
				patterns_text=CASE WHEN $3='static' THEN $6 ELSE patterns_text END,
				external_url=CASE WHEN $3='dynamic' THEN $7 ELSE '' END,
				pattern_count=CASE WHEN $3='static' THEN $8 ELSE pattern_count END,
				schedule_enabled=$9, schedule_days=$10, schedule_start_min=$11, schedule_end_min=$12,
				updated_at=now(),
				-- Clear cache when switching away from dynamic or changing URL.
				cached_patterns=CASE
					WHEN $3<>'dynamic' THEN ''
					WHEN external_url IS DISTINCT FROM $7 THEN ''
					ELSE cached_patterns END,
				last_fetch_status=CASE
					WHEN $3<>'dynamic' THEN ''
					WHEN external_url IS DISTINCT FROM $7 THEN ''
					ELSE last_fetch_status END,
				etag=CASE
					WHEN $3<>'dynamic' OR external_url IS DISTINCT FROM $7 THEN ''
					ELSE etag END,
				content_hash=CASE
					WHEN $3<>'dynamic' OR external_url IS DISTINCT FROM $7 THEN ''
					ELSE content_hash END
			WHERE id=$1::uuid`,
			id, req.Name, req.ListType, req.Action, enabled,
			req.PatternsText, req.ExternalURL, patternCount,
			req.ScheduleEnabled, req.ScheduleDays, req.ScheduleStartMin, req.ScheduleEndMin)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, pgx.ErrNoRows
		}
		return audit.Entry{Action: "activity.web_filter_update", ObjectType: "activity_web_filter_list", ObjectID: id,
			Details: map[string]any{"name": req.Name, "list_type": req.ListType}}, nil
	})
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "lista nie istnieje")
			return
		}
		s.txErr(w, r, err)
		return
	}
	if req.ListType == "dynamic" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			_, _ = s.fetchWebFilterList(ctx, id, true)
		}()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleWebFilterListDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM activity_web_filter_lists
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, pgx.ErrNoRows
		}
		return audit.Entry{Action: "activity.web_filter_delete", ObjectType: "activity_web_filter_list", ObjectID: id}, nil
	})
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "lista nie istnieje")
			return
		}
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleWebFilterListFetch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	res, err := s.fetchWebFilterList(r.Context(), id, true)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "lista nie istnieje")
			return
		}
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "status": res.Status, "error": res.Error,
		"pattern_count": len(res.Patterns), "bytes_read": res.BytesRead,
	})
}

func (s *Server) fetchWebFilterList(ctx context.Context, id string, force bool) (webfilter.FetchResult, error) {
	var listType, urlStr, prevETag, prevHash string
	err := s.Store.DB.QueryRow(ctx, `
		SELECT list_type, external_url, etag, content_hash
		FROM activity_web_filter_lists WHERE id=$1::uuid`, id).
		Scan(&listType, &urlStr, &prevETag, &prevHash)
	if err != nil {
		return webfilter.FetchResult{}, err
	}
	if listType != "dynamic" {
		return webfilter.FetchResult{}, errBad("lista nie jest dynamiczna")
	}
	if err := webfilter.ValidateExternalURL(urlStr); err != nil {
		return webfilter.FetchResult{}, err
	}
	etag := prevETag
	if force {
		etag = ""
	}
	client := &http.Client{Timeout: 60 * time.Second}
	res := webfilter.FetchURL(ctx, client, urlStr, etag)
	now := time.Now().UTC()
	if res.Status == "not_modified" {
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE activity_web_filter_lists SET
				last_fetched_at=$2, last_fetch_status='not_modified', last_fetch_error='',
				etag=COALESCE(NULLIF($3,''), etag), updated_at=now()
			WHERE id=$1::uuid`, id, now, res.ETag)
		return res, nil
	}
	if res.Status == "error" {
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE activity_web_filter_lists SET
				last_fetched_at=$2, last_fetch_status='error', last_fetch_error=$3, updated_at=now()
			WHERE id=$1::uuid`, id, now, truncateStr(res.Error, 500))
		return res, nil
	}
	if !force && res.ContentHash != "" && res.ContentHash == prevHash {
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE activity_web_filter_lists SET
				last_fetched_at=$2, last_fetch_status='not_modified', last_fetch_error='',
				etag=COALESCE(NULLIF($3,''), etag), updated_at=now()
			WHERE id=$1::uuid`, id, now, res.ETag)
		res.Status = "not_modified"
		return res, nil
	}
	joined := webfilter.JoinPatterns(res.Patterns)
	_, err = s.Store.DB.Exec(ctx, `
		UPDATE activity_web_filter_lists SET
			cached_patterns=$2, pattern_count=$3,
			last_fetched_at=$4, last_fetch_status=$5, last_fetch_error='',
			etag=$6, content_hash=$7, updated_at=now()
		WHERE id=$1::uuid`,
		id, joined, len(res.Patterns), now, res.Status, res.ETag, res.ContentHash)
	return res, err
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// RefreshDynamicWebFilterLists fetches due dynamic lists (background worker).
// Returns number of lists attempted.
func (s *Server) RefreshDynamicWebFilterLists(ctx context.Context) (int, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text FROM activity_web_filter_lists
		WHERE list_type='dynamic' AND enabled
		  AND (
			last_fetched_at IS NULL
			OR last_fetched_at < now() - interval '5 minutes'
			OR last_fetch_status IN ('', 'error')
		)
		ORDER BY last_fetched_at NULLS FIRST
		LIMIT 20`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	n := 0
	for _, id := range ids {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		_, _ = s.fetchWebFilterList(cctx, id, false)
		cancel()
		n++
	}
	return n, nil
}
