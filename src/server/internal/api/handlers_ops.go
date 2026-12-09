package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentpkg"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ---------- helpers ----------

var reHHMM = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
var reDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
var reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var reVersion = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,4}$`)

func minutesOf(hhmm string) int {
	h, _ := strconv.Atoi(hhmm[:2])
	m, _ := strconv.Atoi(hhmm[3:])
	return h*60 + m
}

// MaintenanceStart/End — domyślne (sugerowane) okno nocne Europe/Warsaw; plany mogą
// używać dowolnego okna w ramach ValidServiceWindow (max 12 h, może przekraczać północ).
const (
	MaintenanceStart = "20:00"
	MaintenanceEnd   = "02:00"
	MaxWindowMinutes = 12 * 60
)

// ValidServiceWindow reports whether [start,end] is a usable service window
// (valid HH:MM, start≠end, duration 1..MaxWindowMinutes; may cross midnight).
func ValidServiceWindow(start, end string) bool {
	if !reHHMM.MatchString(start) || !reHHMM.MatchString(end) || start == end {
		return false
	}
	s, e := minutesOf(start), minutesOf(end)
	dur := (e - s + 1440) % 1440
	return dur > 0 && dur <= MaxWindowMinutes
}

// WindowInside keeps the historical night-window helper (20:00–02:00) for tests/compat.
func WindowInside(start, end string) bool {
	if !ValidServiceWindow(start, end) {
		return false
	}
	norm := func(m int) int { // map to minutes since 20:00 (0..1439)
		return ((m - minutesOf(MaintenanceStart)) + 1440) % 1440
	}
	ws, we := norm(minutesOf(start)), norm(minutesOf(end))
	limit := norm(minutesOf(MaintenanceEnd)) // 360
	return ws < we && we <= limit
}

func validDate(d string, now time.Time) bool {
	if !reDate.MatchString(d) {
		return false
	}
	t, err := time.ParseInLocation("2006-01-02", d, warsaw())
	if err != nil {
		return false
	}
	today := now.In(warsaw()).Truncate(24 * time.Hour)
	return !t.Before(today.AddDate(0, 0, -1)) && t.Before(now.AddDate(0, 3, 0))
}

func warsaw() *time.Location {
	if l, err := time.LoadLocation("Europe/Warsaw"); err == nil {
		return l
	}
	return time.FixedZone("CET", 3600)
}

func (s *Server) txAudit(r *http.Request, fn func(tx pgx.Tx) (audit.Entry, error)) error {
	return pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		e, err := fn(tx)
		if err != nil {
			return err
		}
		c := current(r)
		e.ActorType, e.ActorID, e.IP = "user", c.User.ID, clientIP(r)
		if e.Result == "" {
			e.Result = "ok"
		}
		return audit.RecordTx(r.Context(), tx, e)
	})
}

func (s *Server) txErr(w http.ResponseWriter, r *http.Request, err error) {
	var ue userErr
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 404, "not_found", "Nie znaleziono.")
	case errors.As(err, &ue):
		writeErr(w, ue.status, ue.code, ue.msg)
	default:
		s.internalErr(w, r, err)
	}
}

type userErr struct {
	status    int
	code, msg string
}

func (e userErr) Error() string { return e.msg }

// ---------- agents & enrollment ----------

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	tid, bid := requestScope(r)
	includeSuperseded := r.URL.Query().Get("include_superseded") == "1" ||
		r.URL.Query().Get("include_superseded") == "true"
	agents, err := s.Store.ListAgentsOpts(r.Context(), tid, bid, store.ListAgentsOpts{IncludeSuperseded: includeSuperseded})
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	pkgLatest := s.annotateOutdatedFromPackage(agents)
	var tenants []store.Tenant
	if tid != "" {
		all, err := s.Store.ListTenants(r.Context())
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		for _, t := range all {
			if t.ID == tid {
				tenants = append(tenants, t)
				break
			}
		}
	} else {
		tenants, err = s.Store.ListTenants(r.Context())
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
	}
	resp := map[string]any{"agents": nz(agents), "tenants": nz(tenants), "demo": s.Cfg.DemoData,
		"latest_package":     pkgLatest,
		"enrollment_enabled": s.CA != nil && !isClientUser(c.User), "agent_server_pin": s.Cfg.AgentServerPin, "public_url": s.Cfg.PublicURL}
	if auth.HasRole(c.User.Role, auth.RoleAdmin) {
		tokens, err := s.Store.ListEnrollmentTokens(r.Context())
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		resp["tokens"] = nz(tokens)
	}
	writeJSON(w, 200, resp)
}

func nz[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Description string `json:"description"`
		TTLHours    int    `json:"ttl_hours"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(req.TenantID) {
		writeErr(w, 400, "bad_tenant", "Wybierz klienta.")
		return
	}
	if req.TTLHours <= 0 || req.TTLHours > 24 {
		req.TTLHours = 24
	}
	desc := strings.TrimSpace(req.Description)
	if len([]rune(desc)) > 200 {
		writeErr(w, 400, "bad_description", "Opis jest za długi.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	token := "arnet-enr-" + auth.RandomToken(24)
	exp := s.now().Add(time.Duration(req.TTLHours) * time.Hour)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `INSERT INTO enrollment_tokens (tenant_id, token_hash, description, expires_at, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id::text`,
			req.TenantID, auth.HashToken(token), desc, exp, current(r).User.ID).Scan(&id)
		return audit.Entry{Action: "enrollment_token.create", ObjectType: "enrollment_token", ObjectID: id, Details: map[string]any{"tenant_id": req.TenantID, "ttl_hours": req.TTLHours}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "token": token, "expires_at": exp})
}

func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `UPDATE enrollment_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL AND used_at IS NULL`, id)
		if err == nil && tag.RowsAffected() == 0 {
			err = store.ErrNotFound
		}
		return audit.Entry{Action: "enrollment_token.revoke", ObjectType: "enrollment_token", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleTokenDelete removes expired or revoked enrollment tokens (not active unused ones).
func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono tokenu.")
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM enrollment_tokens
			WHERE id=$1::uuid
			  AND (
			    revoked_at IS NOT NULL
			    OR expires_at < now()
			  )`, id)
		if err == nil && tag.RowsAffected() == 0 {
			err = userErr{409, "not_deletable", "Można usuwać tylko tokeny wygasłe lub unieważnione (nie aktywne)."}
		}
		return audit.Entry{Action: "enrollment_token.delete", ObjectType: "enrollment_token", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAgentDetail(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	d, err := s.Store.GetAgentDetail(r.Context(), id)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	tid, bid := requestScope(r)
	if tid != "" && (d.TenantID != tid || (bid != "" && d.BranchID != bid)) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	refineAgentDetailOTA(d, s.agentDistDir())
	writeJSON(w, 200, d)
}

// refineAgentDetailOTA aligns detail outdated with on-disk ZIP (same as list) and
// re-derives update_status without a second commands query.
func refineAgentDetailOTA(d *store.AgentDetail, distDir string) {
	if d == nil {
		return
	}
	if pkg, err := agentpkg.Latest(distDir); err == nil && pkg != nil && pkg.Version != "" && d.Status != "revoked" {
		if store.CompareVersions(d.AgentVersion, pkg.Version) < 0 {
			d.Outdated = true
		}
	}
	switch {
	case d.UpdateStatus == "updating":
		return
	case d.UpdateStatus == "failed" && d.Outdated:
		return
	case d.Outdated:
		d.UpdateStatus = "outdated"
		d.UpdateError = ""
	default:
		d.UpdateStatus = "current"
		d.UpdateError = ""
		d.TargetVersion = ""
	}
}

func (s *Server) handleAgentLiveMetrics(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	d, err := s.Store.GetAgentDetail(r.Context(), id)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	tid, bid := requestScope(r)
	if tid != "" && (d.TenantID != tid || (bid != "" && d.BranchID != bid)) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT observed_at, cpu_pct, mem_pct, disk_pct, net_bps
		FROM agent_live_metrics
		WHERE agent_id=$1::uuid AND observed_at > now() - interval '24 hours'
		ORDER BY observed_at ASC LIMIT 1500`, id)
	if err != nil {
		// Pre-migrate / missing net_bps column: empty series.
		writeJSON(w, 200, map[string]any{"points": []any{}, "hours": 24})
		return
	}
	defer rows.Close()
	var points []map[string]any
	for rows.Next() {
		var at time.Time
		var cpu, mem, disk, net *float64
		if err := rows.Scan(&at, &cpu, &mem, &disk, &net); err != nil {
			s.internalErr(w, r, err)
			return
		}
		points = append(points, map[string]any{
			"t": at, "cpu_pct": cpu, "mem_pct": mem, "disk_pct": disk, "net_bps": net,
		})
	}
	if points == nil {
		points = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"points": points, "hours": 24})
}

// handleAgentLiveStreamHint returns the latest live_* metrics plus a UI note
// for the "podstawowe" tab auto-refresh feature (Wave 7).
// The endpoint is lightweight: it only fetches the agent row, not the full
// history time-series, so it is safe to poll every 15 s.
func (s *Server) handleAgentLiveStreamHint(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	d, err := s.Store.GetAgentDetail(r.Context(), id)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	tid, bid := requestScope(r)
	if tid != "" && (d.TenantID != tid || (bid != "" && d.BranchID != bid)) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	// Derive online from status + last heartbeat (agent active within 3 min).
	online := d.Status == "active" && d.LastHeartbeat != nil && time.Since(*d.LastHeartbeat) < 3*time.Minute
	writeJSON(w, 200, map[string]any{
		"agent_id":        d.ID,
		"hostname":        d.Hostname,
		"status":          d.Status,
		"online":          online,
		"live_cpu_pct":    d.LiveCpuPct,
		"live_mem_pct":    d.LiveMemPct,
		"live_disk_pct":   d.LiveDiskPct,
		"live_net_bps":    d.LiveNetBps,
		"live_metrics_at": d.LiveMetricsAt,
		"note": "Odświeżaj co 15 s z zakładki Podstawowe; nie pobiera historii — lekkie żądanie.",
	})
}

func (s *Server) handleAgentInventoryChanges(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	d, err := s.Store.GetAgentDetail(r.Context(), id)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	tid, bid := requestScope(r)
	if tid != "" && (d.TenantID != tid || (bid != "" && d.BranchID != bid)) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, observed_at, category, change_type, item_key, summary, COALESCE(details,'{}'::jsonb)
		FROM inventory_changes WHERE agent_id=$1::uuid
		ORDER BY observed_at DESC LIMIT 200`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var rid int64
		var at time.Time
		var cat, typ, key, summary string
		var details []byte
		if err := rows.Scan(&rid, &at, &cat, &typ, &key, &summary, &details); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var det any = map[string]any{}
		_ = json.Unmarshal(details, &det)
		list = append(list, map[string]any{
			"id": rid, "observed_at": at, "category": cat, "change_type": typ,
			"item_key": key, "summary": summary, "details": det,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"changes": list})
}

func (s *Server) handleAgentRevoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
		Reason   string `json:"reason"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		host, err := store.RevokeAgentTx(r.Context(), tx, id, trunc(strings.TrimSpace(req.Reason), 200))
		return audit.Entry{Action: "agent.revoke", ObjectType: "agent", ObjectID: id, Details: map[string]any{"hostname": host, "reason": trunc(req.Reason, 200)}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleAgentDelete permanently removes a revoked agent from the panel (enrolled or not).
func (s *Server) handleAgentDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		host, enrolled, err := store.DeleteRevokedAgentTx(r.Context(), tx, id)
		if errors.Is(err, store.ErrAgentNotDeletable) {
			err = userErr{409, "not_revoked", "Usunąć można tylko agenta ze statusem odwołany."}
		}
		return audit.Entry{
			Action: "agent.delete", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"hostname": host, "was_enrolled": enrolled},
		}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type selfUpdateQueued struct {
	CommandID     string `json:"command_id"`
	Hostname      string `json:"hostname"`
	FromVersion   string `json:"from_version"`
	TargetVersion string `json:"target_version"`
	Package       string `json:"package"`
	Online        bool   `json:"online"`
}

// loadLatestSignedPackage returns the newest endpoint agent ZIP under AgentDistDir with a valid .sig.
func (s *Server) loadLatestSignedPackage() (*agentpkg.Info, string, error) {
	return s.loadLatestSignedPackageForRole("")
}

// loadLatestSignedPackageForRole picks ArNetAgent-*-win-x64.zip or ArNetScanServer-*-win-x64.zip.
func (s *Server) loadLatestSignedPackageForRole(role string) (*agentpkg.Info, string, error) {
	pkg, err := agentpkg.LatestForRole(s.agentDistDir(), role)
	if err != nil {
		return nil, "", err
	}
	if pkg == nil {
		if strings.EqualFold(role, "scan_server") {
			return nil, "", userErr{404, "no_package", "Brak paczki Scan Server OTA — wgraj ArNetScanServer-*-win-x64.zip (+ .sig)."}
		}
		return nil, "", userErr{404, "no_package", "Brak paczki agenta w /opt/arnet/downloads — najpierw wgraj ArNetAgent-*-win-x64.zip."}
	}
	if !agentpkg.SupportsSignedUpdates(pkg.Version) {
		return nil, "", userErr{409, "unsafe_package_version", "Paczka musi zawierać agenta w wersji co najmniej 0.4.3."}
	}
	if err := agentpkg.EnsureSHA256(pkg); err != nil {
		return nil, "", err
	}
	sig, err := agentpkg.Signature(pkg.Path)
	if err != nil {
		return nil, "", userErr{409, "missing_package_signature", "Brak poprawnego pliku podpisu ZIP.sig obok paczki."}
	}
	return pkg, sig, nil
}

func (s *Server) agentRole(ctx context.Context, agentID string) string {
	var role string
	_ = s.Store.DB.QueryRow(ctx, `
		SELECT lower(COALESCE(modules_status->>'role',''))
		FROM agents WHERE id=$1::uuid`, agentID).Scan(&role)
	return role
}

// annotateOutdatedFromPackage marks agents older than the on-disk ZIP as outdated
// and re-derives OTA update_status (variant B) after Outdated may flip.
func (s *Server) annotateOutdatedFromPackage(agents []store.AgentRow) string {
	pkg, err := agentpkg.Latest(s.agentDistDir())
	if err != nil || pkg == nil || pkg.Version == "" {
		for i := range agents {
			store.DeriveAgentUpdateStatus(&agents[i])
		}
		return ""
	}
	for i := range agents {
		if agents[i].Status == "revoked" {
			store.DeriveAgentUpdateStatus(&agents[i])
			continue
		}
		if store.CompareVersions(agents[i].AgentVersion, pkg.Version) < 0 {
			agents[i].Outdated = true
		}
		store.DeriveAgentUpdateStatus(&agents[i])
	}
	return pkg.Version
}

func (s *Server) queueAgentSelfUpdate(r *http.Request, agentID string, force bool, pkg *agentpkg.Info, signature string) (selfUpdateQueued, error) {
	var out selfUpdateQueued
	var host, ver, status, role string
	var online bool
	err := s.Store.DB.QueryRow(r.Context(), `SELECT hostname, COALESCE(agent_version,''), status::text,
		(last_heartbeat_at IS NOT NULL AND last_heartbeat_at > now() - interval '3 minutes'),
		lower(COALESCE(modules_status->>'role',''))
		FROM agents WHERE id=$1`, agentID).Scan(&host, &ver, &status, &online, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, userErr{404, "not_found", "Nie znaleziono agenta."}
	}
	if err != nil {
		return out, err
	}
	if status == "revoked" {
		return out, userErr{409, "revoked", "Agent jest odwołany — nie można zlecić aktualizacji."}
	}
	if !agentpkg.SupportsSignedUpdates(ver) {
		return out, userErr{409, "manual_migration_required", "Agent wymaga ręcznej migracji z zaufanego źródła do wersji co najmniej 0.4.3."}
	}
	// When caller passed a generic endpoint ZIP, re-resolve for scan_server hosts.
	if role == "scan_server" && (pkg == nil || pkg.Kind == agentpkg.KindZip) {
		spkg, ssig, serr := s.loadLatestSignedPackageForRole("scan_server")
		if serr != nil {
			return out, serr
		}
		pkg, signature = spkg, ssig
	}
	if !force && store.CompareVersions(ver, pkg.Version) >= 0 {
		return out, userErr{409, "already_current", "Agent ma już wersję " + ver + " (≥ " + pkg.Version + "). Użyj force, aby wymusić ponowną instalację."}
	}
	if role == "" {
		role = "endpoint"
	}
	downloadPath := "/agent/v1/package/download?name=" + url.QueryEscape(pkg.Name)
	payload := map[string]any{
		"target_version":    pkg.Version,
		"package_name":      pkg.Name,
		"sha256":            pkg.SHA256,
		"package_signature": signature,
		"size":              pkg.Size,
		"download_path":     downloadPath,
		"agent_role":        role,
		"force":             force,
	}
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if _, err := tx.Exec(r.Context(), `UPDATE commands SET status='cancelled', finished_at=now()
			WHERE agent_id=$1 AND type='self_update' AND status IN ('queued','delivered')`, agentID); err != nil {
			return audit.Entry{}, err
		}
		var err error
		cmdID, err = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "self_update", payload, 2*time.Hour, &uid, &uid)
		return audit.Entry{
			Action: "agent.self_update", ObjectType: "agent", ObjectID: agentID,
			Details: map[string]any{"hostname": host, "from": ver, "to": pkg.Version, "command_id": cmdID, "sha256": pkg.SHA256, "force": force, "agent_role": role, "package": pkg.Name},
		}, err
	})
	if err != nil {
		return out, err
	}
	out = selfUpdateQueued{
		CommandID: cmdID, Hostname: host, FromVersion: ver,
		TargetVersion: pkg.Version, Package: pkg.Name, Online: online,
	}
	return out, nil
}

// handleAgentSelfUpdate queues a self_update command so the agent downloads the latest
// ZIP from /agent/v1/package/download (mTLS) and replaces its binary.
func (s *Server) handleHostUsers(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	view, err := s.Store.ListHostUsersView(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	rows := view.Users
	if accts := activityAccounts(r); len(accts) > 0 {
		rows = filterHostUsersByAccounts(rows, accts)
	}
	if rows == nil {
		rows = []store.HostUserRow{}
	}
	vault, err := s.Store.ListHostCredentialAccounts(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	admins, logged, disabled, withPass := 0, 0, 0, 0
	hosts := map[string]bool{}
	for i := range rows {
		u := &rows[i]
		hosts[u.AgentID] = true
		if u.IsAdmin {
			admins++
		}
		if u.LoggedOn {
			logged++
		}
		if u.Disabled != nil && *u.Disabled {
			disabled++
		}
		if meta, ok := vault[u.AgentID][strings.ToLower(u.Account)]; ok {
			u.HasPassword = true
			t := meta.UpdatedAt
			u.PasswordUpdated = &t
			withPass++
		}
	}
	var primaries, others []store.HostUserRow
	for _, u := range rows {
		if u.IsPrimary {
			primaries = append(primaries, u)
		} else if u.Kind != "group" {
			others = append(others, u)
		}
	}
	if primaries == nil {
		primaries = []store.HostUserRow{}
	}
	if others == nil {
		others = []store.HostUserRow{}
	}
	writeJSON(w, 200, map[string]any{
		"users":     rows,
		"primaries": primaries,
		"others":    others,
		"stats": map[string]any{
			"accounts": len(rows), "hosts": len(hosts), "primaries": len(primaries), "others": len(others),
			"admins": admins, "logged_on": logged, "disabled": disabled, "with_password": withPass,
		},
		"note": "Passwords are operator-managed in the panel vault (AES-GCM). Windows does not expose existing passwords — agents never exfiltrate them.",
	})
}

func (s *Server) handleHostCredentialSet(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
		Account  string `json:"account"`
		Username string `json:"username"`
		Domain   string `json:"domain"`
		Password string `json:"password"`
		Apply    bool   `json:"apply"` // push to agent via set_local_password
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	req.Account = strings.TrimSpace(req.Account)
	req.Username = strings.TrimSpace(req.Username)
	req.Domain = strings.TrimSpace(req.Domain)
	if req.Account == "" && req.Username != "" {
		if req.Domain != "" {
			req.Account = req.Domain + "\\" + req.Username
		} else {
			req.Account = req.Username
		}
	}
	if req.Username == "" && req.Account != "" {
		parts := strings.SplitN(req.Account, "\\", 2)
		if len(parts) == 2 {
			req.Domain, req.Username = parts[0], parts[1]
		} else {
			req.Username = parts[0]
		}
	}
	if req.Username == "" || len(req.Password) < 1 {
		writeErr(w, 400, "bad_request", "Wymagane konto i hasło.")
		return
	}
	if len(req.Password) > 256 {
		writeErr(w, 400, "bad_request", "Hasło zbyt długie.")
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var host, status string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT hostname, status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&host, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status == "revoked" {
		writeErr(w, 409, "revoked", "Agent jest odwołany.")
		return
	}
	aad := []byte("hostcred:" + agentID + ":" + strings.ToLower(req.Account))
	enc, err := s.Box.Seal([]byte(req.Password), aad)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := s.Store.UpsertHostCredential(r.Context(), tx, agentID, req.Account, req.Username, req.Domain, enc, uid); err != nil {
			return audit.Entry{}, err
		}
		details := map[string]any{"hostname": host, "account": req.Account, "apply": req.Apply}
		if req.Apply {
			var e error
			cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "set_local_password", map[string]any{
				"username": req.Username,
				"account":  req.Account,
				"password": req.Password,
			}, 30*time.Minute, &uid, &uid)
			if e != nil {
				return audit.Entry{}, e
			}
			details["command_id"] = cmdID
		}
		return audit.Entry{Action: "host_credential.set", ObjectType: "agent", ObjectID: agentID, Details: details}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	note := "Hasło zapisane w panelu (szyfrowane)."
	if req.Apply {
		note += " Komenda set_local_password w kolejce — agent ustawi hasło lokalnie."
	}
	writeJSON(w, 200, map[string]any{"ok": true, "account": req.Account, "command_id": cmdID, "note": note})
}

func (s *Server) handleHostCredentialReveal(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
		Account  string `json:"account"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(agentID) || strings.TrimSpace(req.Account) == "" {
		writeErr(w, 400, "bad_request", "Wymagane agent i konto.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	username, enc, err := s.Store.GetHostCredentialEnc(r.Context(), agentID, req.Account)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "not_found", "Brak hasła w panelu dla tego konta.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	aad := []byte("hostcred:" + agentID + ":" + strings.ToLower(strings.TrimSpace(req.Account)))
	plain, err := s.Box.Open(enc, aad)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{Action: "host_credential.reveal", ObjectType: "agent", ObjectID: agentID,
			Details: map[string]any{"account": req.Account}}, nil
	})
	writeJSON(w, 200, map[string]any{"ok": true, "account": req.Account, "username": username, "password": string(plain)})
}

func (s *Server) handleAgentInventoryRefresh(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var host, status string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT hostname, status::text FROM agents WHERE id=$1::uuid`, id).Scan(&host, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status == "revoked" {
		writeErr(w, 409, "revoked", "Agent jest odwołany.")
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "collect_inventory", map[string]any{}, 30*time.Minute, &uid, &uid)
		if e != nil {
			return audit.Entry{}, e
		}
		return audit.Entry{Action: "agent.inventory_refresh", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"hostname": host, "command_id": cmdID}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "command_id": cmdID, "hostname": host,
		"note": "Komenda collect_inventory w kolejce — lokalni administratorzy pojawią się w szczegółach po następnym cyklu agenta.",
	})
}

func (s *Server) handleAgentSelfUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
		Force    bool   `json:"force"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	role := s.agentRole(r.Context(), id)
	pkg, sig, err := s.loadLatestSignedPackageForRole(role)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	res, err := s.queueAgentSelfUpdate(r, id, req.Force, pkg, sig)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "command_id": res.CommandID, "hostname": res.Hostname,
		"from_version": res.FromVersion, "target_version": res.TargetVersion,
		"package": res.Package, "online": res.Online, "agent_role": role,
		"note": "Komenda self_update w kolejce — agent pobierze paczkę po mTLS przy następnym cyklu (≤ ~60 s gdy online).",
	})
}

// handleAgentsUpdateOutdated queues self_update for every non-revoked agent older than the on-disk package.
func (s *Server) handleAgentsUpdateOutdated(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TOTPCode string   `json:"totp_code"`
		AgentIDs []string `json:"agent_ids"` // optional subset; empty = all outdated in scope
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, bid := requestScope(r)
	agents, err := s.Store.ListAgents(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	s.annotateOutdatedFromPackage(agents)
	want := map[string]bool{}
	for _, id := range req.AgentIDs {
		if reUUID.MatchString(id) {
			want[id] = true
		}
	}
	var queued []selfUpdateQueued
	var skipped []map[string]any
	var targetVer, targetPkg string
	for _, a := range agents {
		if a.Status == "revoked" || !a.Outdated {
			continue
		}
		if len(want) > 0 && !want[a.ID] {
			continue
		}
		role := s.agentRole(r.Context(), a.ID)
		pkg, sig, err := s.loadLatestSignedPackageForRole(role)
		if err != nil {
			reason := err.Error()
			if ue, ok := err.(userErr); ok {
				reason = ue.msg
			}
			skipped = append(skipped, map[string]any{"id": a.ID, "hostname": a.Hostname, "reason": reason})
			continue
		}
		if targetVer == "" {
			targetVer, targetPkg = pkg.Version, pkg.Name
		}
		res, err := s.queueAgentSelfUpdate(r, a.ID, false, pkg, sig)
		if err != nil {
			reason := err.Error()
			if ue, ok := err.(userErr); ok {
				reason = ue.msg
			}
			skipped = append(skipped, map[string]any{"id": a.ID, "hostname": a.Hostname, "reason": reason})
			continue
		}
		queued = append(queued, res)
	}
	if queued == nil {
		queued = []selfUpdateQueued{}
	}
	if skipped == nil {
		skipped = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "target_version": targetVer, "package": targetPkg,
		"queued": queued, "skipped": skipped,
		"note": "Zlecono self_update (agent ZIP lub Scan Server ZIP wg roli). Hosty < 0.4.3 wymagają ręcznej migracji (MSI/ZIP).",
	})
}

// ---------- security events & alerts ----------

func (s *Server) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 || hours > 24*90 {
		hours = 24
	}
	eid, _ := strconv.Atoi(q.Get("event_id"))
	host := strings.TrimSpace(q.Get("host"))
	if len(host) > 64 {
		host = host[:64]
	}
	since := s.now().Add(-time.Duration(hours) * time.Hour)
	tid, bid := requestScope(r)
	items, total, err := s.Store.ListSecurityEvents(r.Context(), store.EventFilter{
		EventID: eid, Host: host, Since: since, Limit: 200, TenantID: tid, BranchID: bid,
	})
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	stats, err := s.Store.EventStats(r.Context(), since, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	top, err := s.Store.TopFailedSources(r.Context(), since, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": nz(items), "total": total, "stats": nz(stats), "top_sources": nz(top), "since": since})
}

// handleSystemErrors lists Application/System Error+Critical events from agents (Event Log light).
func (s *Server) handleSystemErrors(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 || hours > 24*90 {
		hours = 24
	}
	host := strings.TrimSpace(q.Get("host"))
	if len(host) > 64 {
		host = host[:64]
	}
	logName := strings.TrimSpace(q.Get("log"))
	agentID := strings.TrimSpace(q.Get("agent_id"))
	since := s.now().Add(-time.Duration(hours) * time.Hour)
	tid, bid := requestScope(r)

	args := []any{since}
	where := []string{"e.time_created >= $1"}
	n := 2
	if tid != "" {
		where = append(where, "a.tenant_id=$"+strconv.Itoa(n)+"::uuid")
		args = append(args, tid)
		n++
	}
	if bid != "" {
		where = append(where, "a.branch_id=$"+strconv.Itoa(n)+"::uuid")
		args = append(args, bid)
		n++
	}
	if host != "" {
		where = append(where, "a.hostname ILIKE $"+strconv.Itoa(n))
		args = append(args, "%"+host+"%")
		n++
	}
	if logName != "" {
		where = append(where, "e.log_name=$"+strconv.Itoa(n))
		args = append(args, logName)
		n++
	}
	if reUUID.MatchString(agentID) {
		where = append(where, "e.agent_id=$"+strconv.Itoa(n)+"::uuid")
		args = append(args, agentID)
		n++
	}
	_ = n
	sql := `
		SELECT e.id::text, a.hostname, COALESCE(t.name,''), e.log_name, e.provider, e.event_id, e.level,
			LEFT(e.message, 500), e.time_created
		FROM system_errors e
		JOIN agents a ON a.id=e.agent_id
		LEFT JOIN tenants t ON t.id=a.tenant_id
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY e.time_created DESC LIMIT 200`
	rows, err := s.Store.DB.Query(r.Context(), sql, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, hostname, client, logN, provider, level, msg string
		var eid int
		var ts time.Time
		if err := rows.Scan(&id, &hostname, &client, &logN, &provider, &eid, &level, &msg, &ts); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "host": hostname, "client": client, "log_name": logN, "provider": provider,
			"event_id": eid, "level": level, "message": msg, "time_created": ts,
		})
	}
	writeJSON(w, 200, map[string]any{"items": nz(list), "since": since, "total": len(list)})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	list, err := s.Store.ListAlerts(r.Context(), r.URL.Query().Get("status"), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": nz(list)})
}

func (s *Server) handleAlertStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		if !reUUID.MatchString(id) {
			writeErr(w, 404, "not_found", "Nie znaleziono.")
			return
		}
		tid, bid := requestScope(r)
		err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
			err := store.SetAlertStatusTx(r.Context(), tx, id, status, current(r).User.ID, tid, bid)
			return audit.Entry{Action: "alert." + status, ObjectType: "alert", ObjectID: id}, err
		})
		if err != nil {
			s.txErr(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}
}

// ---------- backups / Nakivo ----------

func (s *Server) handleBackupJobs(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	jobs, err := s.Store.ListBackupJobs(r.Context(), tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	conn, err := s.Store.GetNakivo(r.Context(), tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	in := 0
	for _, j := range jobs {
		if j.InRPO {
			in++
		}
	}
	status := "Konektor Nakivo: skonfiguruj Director i skaner LAN, potem Synchronizuj."
	if conn != nil {
		if conn.PendingCommandID != "" {
			host := conn.ProbeHostname
			if host == "" {
				host = "skaner LAN"
			}
			status = "Nakivo: sync w toku przez " + host
		} else if conn.LastError != "" {
			status = "Nakivo: " + conn.LastError
		} else if conn.LastPollAt != nil {
			via := ""
			if conn.ProbeHostname != "" {
				via = " (przez " + conn.ProbeHostname + ")"
			}
			status = "Nakivo: ostatnia synchronizacja " + conn.LastPollAt.Format(time.RFC3339) + via
		}
	}
	cands, _ := s.Store.ListNakivoProbeCandidates(r.Context(), tid)
	if cands == nil {
		cands = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"jobs": nz(jobs), "in_rpo": in, "total": len(jobs), "nakivo": conn, "connector_status": status, "probe_candidates": cands})
}

func (s *Server) handleNakivoGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	if q := strings.TrimSpace(r.URL.Query().Get("tenant_id")); q != "" && tid == "" {
		tid = q
	}
	conn, err := s.Store.GetNakivo(r.Context(), tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	resolved, _ := s.Store.ResolveNakivoTenant(r.Context(), tid)
	cands, _ := s.Store.ListNakivoProbeCandidates(r.Context(), resolved)
	if cands == nil {
		cands = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"connection": conn, "tenant_id": resolved, "probe_candidates": cands})
}

var reFingerprint = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$`)

func (s *Server) handleNakivoPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string  `json:"tenant_id"`
		BaseURL        string  `json:"base_url"`
		Username       string  `json:"username"`
		Password       string  `json:"password"`
		TLSFingerprint string  `json:"tls_fingerprint"`
		ProbeAgentID   *string `json:"probe_agent_id"`
		TOTPCode       string  `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	u, err := url.Parse(strings.TrimSpace(req.BaseURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || len(req.BaseURL) > 300 {
		writeErr(w, 400, "bad_url", "Adres Director musi mieć postać https://host:port (tylko HTTPS).")
		return
	}
	user := strings.TrimSpace(req.Username)
	if user == "" || len(user) > 128 {
		writeErr(w, 400, "bad_username", "Podaj nazwę konta serwisowego Nakivo.")
		return
	}
	fp := strings.ToUpper(strings.TrimSpace(req.TLSFingerprint))
	if fp != "" && !reFingerprint.MatchString(fp) {
		writeErr(w, 400, "bad_fingerprint", "Odcisk TLS: SHA-256 w formacie AA:BB:…(32 bajty).")
		return
	}
	if len(req.Password) > 256 {
		writeErr(w, 400, "bad_password", "Hasło jest za długie.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	scopeTid, _ := requestScope(r)
	if scopeTid != "" {
		req.TenantID = scopeTid
	}
	tid, err := s.Store.ResolveNakivoTenant(r.Context(), req.TenantID)
	if err != nil {
		writeErr(w, 400, "bad_tenant", "Nieznany klient (tenant).")
		return
	}
	probeOmit := req.ProbeAgentID == nil
	probeID := ""
	if !probeOmit {
		probeID = strings.TrimSpace(*req.ProbeAgentID)
		if probeID != "" {
			if !reUUID.MatchString(probeID) {
				writeErr(w, 400, "bad_probe", "Nieprawidłowy skaner / sonda.")
				return
			}
			var ok bool
			err = s.Store.DB.QueryRow(r.Context(), `
				SELECT EXISTS(
					SELECT 1 FROM agents WHERE id=$1::uuid AND status<>'revoked'
					  AND ($2 = '' OR tenant_id IS NULL OR tenant_id=$2::uuid)
				)`, probeID, tid).Scan(&ok)
			if err != nil || !ok {
				writeErr(w, 400, "bad_probe", "Wybrany skaner/sonda nie należy do tego klienta lub jest odwołany.")
				return
			}
		}
	}
	aad := []byte("nakivo:" + tid)
	var enc []byte
	if req.Password != "" {
		if enc, err = s.Box.Seal([]byte(req.Password), aad); err != nil {
			s.internalErr(w, r, err)
			return
		}
	}
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := store.UpsertNakivoTx(r.Context(), tx, tid, u.String(), user, fp, enc, current(r).User.ID, probeID, probeOmit)
		return audit.Entry{Action: "nakivo.connection_update", ObjectType: "nakivo_connection", ObjectID: tid,
			Details: map[string]any{"tenant_id": tid, "base_url": u.String(), "username": user, "secret_changed": enc != nil,
				"tls_fingerprint_set": fp != "", "probe_agent_id": probeID, "probe_updated": !probeOmit}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) openNakivoSecret(enc []byte, tenantID string) ([]byte, error) {
	plain, err := s.Box.Open(enc, []byte("nakivo:"+tenantID))
	if err == nil {
		return plain, nil
	}
	// legacy AAD for slug=default connections sealed before per-tenant migration
	return s.Box.Open(enc, []byte("nakivo:default"))
}

func (s *Server) handleNakivoSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID     string `json:"tenant_id"`
		ProbeAgentID string `json:"probe_agent_id"`
		TOTPCode     string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	scopeTid, _ := requestScope(r)
	if scopeTid != "" {
		req.TenantID = scopeTid
	}
	tid, err := s.Store.ResolveNakivoTenant(r.Context(), req.TenantID)
	if err != nil {
		writeErr(w, 400, "bad_tenant", "Nieznany klient (tenant).")
		return
	}
	uid := current(r).User.ID
	cmdID, agentID, host, err := s.enqueueNakivoSync(r.Context(), tid, strings.TrimSpace(req.ProbeAgentID), &uid)
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "not configured"):
			writeErr(w, 409, "nakivo_not_configured", "Skonfiguruj adres Director, konto API i hasło.")
		case strings.Contains(msg, "no probe"):
			writeErr(w, 409, "nakivo_no_probe", "Brak skanera/sondy w LAN dla tego klienta. Wybierz Scan Server (lub probe agent) i zapisz połączenie.")
		case strings.Contains(msg, "already queued"):
			writeErr(w, 409, "nakivo_sync_pending", "Synchronizacja już jest w kolejce skanera — poczekaj na wynik.")
		default:
			writeErr(w, 502, "nakivo_sync_failed", msg)
		}
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{ActorType: "user", ActorID: uid, Action: "nakivo.sync_enqueue", ObjectType: "nakivo_connection", ObjectID: tid, Result: "ok",
		Details: map[string]any{"tenant_id": tid, "command_id": cmdID, "probe_agent_id": agentID, "hostname": host}})
	writeJSON(w, 200, map[string]any{
		"ok": true, "queued": true, "command_id": cmdID, "tenant_id": tid,
		"probe_agent_id": agentID, "hostname": host,
		"message": "Sync przez skaner LAN: " + host + " — wynik pojawi się po odczycie API Directora.",
	})
}

// SyncNakivoJobs enqueues LAN probe sync for all configured tenants (background ticker).
func (s *Server) SyncNakivoJobs(ctx context.Context) (int, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT tenant_id::text FROM nakivo_connections
		WHERE COALESCE(octet_length(secret_enc),0) > 0 AND COALESCE(base_url,'') <> ''`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	total := 0
	for rows.Next() {
		var tid string
		if rows.Scan(&tid) != nil {
			continue
		}
		if _, _, _, err := s.enqueueNakivoSync(ctx, tid, "", nil); err != nil {
			if strings.Contains(err.Error(), "already queued") {
				continue
			}
			slog.Warn("nakivo auto-sync enqueue", "tenant", tid, "err", err)
			continue
		}
		total++
	}
	return total, nil
}

func (s *Server) resolveNakivoProbeAgent(ctx context.Context, tid, preferred string) (agentID, hostname string, err error) {
	if preferred != "" {
		if !reUUID.MatchString(preferred) {
			return "", "", fmt.Errorf("no probe: bad id")
		}
		err = s.Store.DB.QueryRow(ctx, `
			SELECT id::text, hostname FROM agents
			WHERE id=$1::uuid AND status<>'revoked'
			  AND ($2 = '' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, preferred, tid).Scan(&agentID, &hostname)
		if err != nil {
			return "", "", fmt.Errorf("no probe: agent not found")
		}
		return agentID, hostname, nil
	}
	_ = s.Store.DB.QueryRow(ctx, `SELECT probe_agent_id::text FROM nakivo_connections WHERE tenant_id=$1::uuid`, tid).Scan(&preferred)
	if preferred != "" {
		return s.resolveNakivoProbeAgent(ctx, tid, preferred)
	}
	// Prefer online scan_server for tenant, else any online agent, else site probe_agent.
	err = s.Store.DB.QueryRow(ctx, `
		SELECT id::text, hostname FROM agents
		WHERE status='active' AND revoked_at IS NULL
		  AND last_heartbeat_at > now() - interval '5 minutes'
		  AND ($1 = '' OR tenant_id=$1::uuid)
		ORDER BY
			CASE WHEN lower(COALESCE(modules_status->>'role',''))='scan_server' THEN 0 ELSE 1 END,
			last_heartbeat_at DESC NULLS LAST
		LIMIT 1`, tid).Scan(&agentID, &hostname)
	if err == nil {
		return agentID, hostname, nil
	}
	err = s.Store.DB.QueryRow(ctx, `
		SELECT a.id::text, a.hostname
		FROM network_sites s
		JOIN agents a ON a.id = s.probe_agent_id
		WHERE s.enabled AND a.status<>'revoked'
		  AND ($1 = '' OR s.tenant_id=$1::uuid)
		ORDER BY CASE WHEN a.last_heartbeat_at > now() - interval '5 minutes' THEN 0 ELSE 1 END,
			a.last_heartbeat_at DESC NULLS LAST
		LIMIT 1`, tid).Scan(&agentID, &hostname)
	if err != nil {
		return "", "", fmt.Errorf("no probe agent online for tenant")
	}
	return agentID, hostname, nil
}

func (s *Server) enqueueNakivoSync(ctx context.Context, tid, preferredProbe string, requestedBy *string) (cmdID, agentID, hostname string, err error) {
	var baseURL, user, fp string
	var secretEnc []byte
	var storedProbe *string
	err = s.Store.DB.QueryRow(ctx, `
		SELECT base_url, username, tls_fingerprint, secret_enc, probe_agent_id::text
		FROM nakivo_connections WHERE tenant_id=$1::uuid`, tid).
		Scan(&baseURL, &user, &fp, &secretEnc, &storedProbe)
	if errors.Is(err, pgx.ErrNoRows) || len(secretEnc) == 0 || strings.TrimSpace(baseURL) == "" {
		return "", "", "", fmt.Errorf("nakivo not configured")
	}
	if err != nil {
		return "", "", "", err
	}
	plain, err := s.openNakivoSecret(secretEnc, tid)
	if err != nil {
		return "", "", "", err
	}
	if preferredProbe == "" && storedProbe != nil {
		preferredProbe = *storedProbe
	}
	agentID, hostname, err = s.resolveNakivoProbeAgent(ctx, tid, preferredProbe)
	if err != nil {
		return "", "", "", err
	}
	var pending string
	_ = s.Store.DB.QueryRow(ctx, `
		SELECT id::text FROM commands
		WHERE agent_id=$1::uuid AND type='nakivo_sync' AND status IN ('queued','delivered','running')
		  AND created_at > now() - interval '15 minutes'
		ORDER BY created_at DESC LIMIT 1`, agentID).Scan(&pending)
	if pending != "" {
		return pending, agentID, hostname, fmt.Errorf("already queued")
	}
	payload := map[string]any{
		"tenant_id":        tid,
		"base_url":         strings.TrimRight(baseURL, "/"),
		"username":         user,
		"password":         string(plain),
		"tls_fingerprint":  fp,
		"read_only":        true,
	}
	err = pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
		var e error
		cmdID, e = store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "nakivo_sync", payload, 30*time.Minute, requestedBy, requestedBy)
		if e != nil {
			return e
		}
		if preferredProbe != "" && (storedProbe == nil || *storedProbe != preferredProbe) {
			_, _ = tx.Exec(ctx, `UPDATE nakivo_connections SET probe_agent_id=$2::uuid, updated_at=now() WHERE tenant_id=$1::uuid`, tid, preferredProbe)
		} else if storedProbe == nil {
			_, _ = tx.Exec(ctx, `UPDATE nakivo_connections SET probe_agent_id=$2::uuid, updated_at=now() WHERE tenant_id=$1::uuid`, tid, agentID)
		}
		return nil
	})
	if err != nil {
		return "", "", "", err
	}
	return cmdID, agentID, hostname, nil
}

func (s *Server) handleBackupJobRPO(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		RPOMinutes int    `json:"rpo_minutes"`
		TOTPCode   string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono joba.")
		return
	}
	if req.RPOMinutes < 15 || req.RPOMinutes > 60*24*30 {
		writeErr(w, 400, "bad_rpo", "rpo_minutes: 15 … 43200.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `UPDATE backup_jobs SET rpo_minutes=$2 WHERE id=$1::uuid`, id, req.RPOMinutes)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono joba."}
		}
		return audit.Entry{Action: "backup.rpo_put", ObjectType: "backup_job", ObjectID: id,
			Details: map[string]any{"rpo_minutes": req.RPOMinutes}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "rpo_minutes": req.RPOMinutes})
}

// ---------- Windows Update ----------

func (s *Server) handlePatches(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	list, err := s.Store.ListPatches(r.Context(), r.URL.Query().Get("missing") != "0", tid, bid, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	// Compliance KPIs for Aktualizacje / client portal (patch posture).
	var hostsTotal, hostsMissing, kbMissing, kbCritical, rebootPending int
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT
			(SELECT count(*)::int FROM agents g
			 WHERE g.status<>'revoked'
			   AND ($1='' OR g.tenant_id=$1::uuid)
			   AND ($2='' OR g.branch_id=$2::uuid)
			   AND ($3='' OR g.id=$3::uuid)),
			(SELECT count(DISTINCT p.agent_id)::int FROM patch_status p
			 JOIN agents g ON g.id=p.agent_id
			 WHERE NOT p.installed AND g.status<>'revoked'
			   AND ($1='' OR g.tenant_id=$1::uuid)
			   AND ($2='' OR g.branch_id=$2::uuid)
			   AND ($3='' OR g.id=$3::uuid)),
			(SELECT count(*)::int FROM patch_status p
			 JOIN agents g ON g.id=p.agent_id
			 WHERE NOT p.installed AND g.status<>'revoked'
			   AND ($1='' OR g.tenant_id=$1::uuid)
			   AND ($2='' OR g.branch_id=$2::uuid)
			   AND ($3='' OR g.id=$3::uuid)),
			(SELECT count(*)::int FROM patch_status p
			 JOIN agents g ON g.id=p.agent_id
			 WHERE NOT p.installed AND g.status<>'revoked'
			   AND lower(p.severity) IN ('critical','important')
			   AND ($1='' OR g.tenant_id=$1::uuid)
			   AND ($2='' OR g.branch_id=$2::uuid)
			   AND ($3='' OR g.id=$3::uuid)),
			(SELECT count(DISTINCT p.agent_id)::int FROM patch_status p
			 JOIN agents g ON g.id=p.agent_id
			 WHERE NOT p.installed AND p.reboot_required AND g.status<>'revoked'
			   AND ($1='' OR g.tenant_id=$1::uuid)
			   AND ($2='' OR g.branch_id=$2::uuid)
			   AND ($3='' OR g.id=$3::uuid))`, tid, bid, agentID).
		Scan(&hostsTotal, &hostsMissing, &kbMissing, &kbCritical, &rebootPending)
	hostsOK := hostsTotal - hostsMissing
	if hostsOK < 0 {
		hostsOK = 0
	}
	pct := 100.0
	if hostsTotal > 0 {
		pct = float64(hostsOK) * 100 / float64(hostsTotal)
	}
	byClient := []map[string]any{}
	cq, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(t.name,'—'),
			count(DISTINCT g.id)::int,
			count(DISTINCT p.agent_id) FILTER (WHERE p.agent_id IS NOT NULL)::int,
			count(p.kb) FILTER (WHERE p.kb IS NOT NULL)::int,
			count(p.kb) FILTER (WHERE p.kb IS NOT NULL AND lower(p.severity) IN ('critical','important'))::int
		FROM agents g
		LEFT JOIN tenants t ON t.id=g.tenant_id
		LEFT JOIN patch_status p ON p.agent_id=g.id AND NOT p.installed
		WHERE g.status<>'revoked'
		  AND ($1='' OR g.tenant_id=$1::uuid)
		  AND ($2='' OR g.branch_id=$2::uuid)
		  AND ($3='' OR g.id=$3::uuid)
		GROUP BY 1
		ORDER BY 3 DESC, 1
		LIMIT 50`, tid, bid, agentID)
	if err == nil {
		defer cq.Close()
		for cq.Next() {
			var client string
			var total, missingHosts, missingKB, crit int
			if cq.Scan(&client, &total, &missingHosts, &missingKB, &crit) != nil {
				continue
			}
			ok := total - missingHosts
			if ok < 0 {
				ok = 0
			}
			cp := 100.0
			if total > 0 {
				cp = float64(ok) * 100 / float64(total)
			}
			byClient = append(byClient, map[string]any{
				"client": client, "hosts_total": total, "hosts_ok": ok,
				"hosts_missing": missingHosts, "kb_missing": missingKB,
				"kb_critical": crit, "compliance_pct": cp,
			})
		}
	}
	writeJSON(w, 200, map[string]any{
		"items": nz(list),
		"compliance": map[string]any{
			"hosts_total": hostsTotal, "hosts_ok": hostsOK, "hosts_missing": hostsMissing,
			"kb_missing": kbMissing, "kb_critical": kbCritical, "reboot_pending": rebootPending,
			"compliance_pct": pct, "by_client": byClient,
		},
	})
}

func (s *Server) handleAgentWuScan(w http.ResponseWriter, r *http.Request) {
	s.enqueueAgentWu(w, r, "wu_scan")
}

func (s *Server) handleAgentWuInstall(w http.ResponseWriter, r *http.Request) {
	s.enqueueAgentWu(w, r, "wu_install")
}

func (s *Server) enqueueAgentWu(w http.ResponseWriter, r *http.Request, cmdType string) {
	agentID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode    string `json:"totp_code"`
		KBFilter    string `json:"kb_filter"`
		AllowReboot bool   `json:"allow_reboot"`
		NotBefore   string `json:"not_before"` // RFC3339 or empty = now
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	ok, err := s.agentVisible(r, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var host, status string
	err = s.Store.DB.QueryRow(r.Context(), `SELECT hostname, status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&host, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status == "revoked" {
		writeErr(w, 409, "revoked", "Agent jest odwołany.")
		return
	}
	var nb time.Time
	if strings.TrimSpace(req.NotBefore) != "" {
		nb, err = time.Parse(time.RFC3339, req.NotBefore)
		if err != nil {
			writeErr(w, 400, "bad_request", "not_before musi być RFC3339.")
			return
		}
	}
	uid := current(r).User.ID
	payload := map[string]any{"kb_filter": strings.TrimSpace(req.KBFilter), "allow_reboot": req.AllowReboot, "mode": map[string]string{"wu_scan": "scan", "wu_install": "install"}[cmdType]}
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var e error
		cmdID, e = store.EnqueueCommandAt(r.Context(), tx, s.CmdSigner, agentID, cmdType, payload, nb, 6*time.Hour, &uid, &uid)
		return audit.Entry{Action: "updates." + cmdType, ObjectType: "agent", ObjectID: agentID, Details: map[string]any{
			"hostname": host, "command_id": cmdID, "kb_filter": req.KBFilter, "not_before": req.NotBefore,
		}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "hostname": host, "type": cmdType,
		"note": "Komenda " + cmdType + " w kolejce dla " + host + "."})
}

const wuBulkMinAgent = "0.5.28"

type wuBulkQueued struct {
	AgentID   string `json:"agent_id"`
	Hostname  string `json:"hostname"`
	CommandID string `json:"command_id"`
}

// handleUpdatesScanAll queues wu_scan for live agents (scope: all | missing KB only).
func (s *Server) handleUpdatesScanAll(w http.ResponseWriter, r *http.Request) {
	s.handleUpdatesBulkWu(w, r, "wu_scan")
}

// handleUpdatesInstallMissing queues wu_install for agents that have pending patches (or explicit IDs).
func (s *Server) handleUpdatesInstallMissing(w http.ResponseWriter, r *http.Request) {
	s.handleUpdatesBulkWu(w, r, "wu_install")
}

func (s *Server) handleUpdatesBulkWu(w http.ResponseWriter, r *http.Request, cmdType string) {
	var req struct {
		TOTPCode    string   `json:"totp_code"`
		AllowReboot bool     `json:"allow_reboot"`
		KBFilter    string   `json:"kb_filter"`
		Scope       string   `json:"scope"` // "all" | "missing" (default missing for install, all for scan)
		AgentIDs    []string `json:"agent_ids"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	scope := strings.TrimSpace(strings.ToLower(req.Scope))
	if scope == "" {
		if cmdType == "wu_install" {
			scope = "missing"
		} else {
			scope = "all"
		}
	}
	if scope != "all" && scope != "missing" {
		writeErr(w, 400, "bad_scope", "scope musi być all lub missing.")
		return
	}
	tid, bid := requestScope(r)
	agents, err := s.Store.ListAgents(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	want := map[string]bool{}
	for _, id := range req.AgentIDs {
		if reUUID.MatchString(id) {
			want[id] = true
		}
	}
	uid := current(r).User.ID
	payload := map[string]any{
		"kb_filter":    strings.TrimSpace(req.KBFilter),
		"allow_reboot": req.AllowReboot && cmdType == "wu_install",
		"mode":         map[string]string{"wu_scan": "scan", "wu_install": "install"}[cmdType],
	}
	var queued []wuBulkQueued
	var skipped []map[string]any
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, a := range agents {
			if a.Status == "revoked" {
				continue
			}
			if len(want) > 0 && !want[a.ID] {
				continue
			}
			if scope == "missing" && a.MissingKB <= 0 {
				skipped = append(skipped, map[string]any{"agent_id": a.ID, "hostname": a.Hostname, "reason": "brak brakujących KB"})
				continue
			}
			if store.CompareVersions(a.AgentVersion, wuBulkMinAgent) < 0 {
				skipped = append(skipped, map[string]any{"agent_id": a.ID, "hostname": a.Hostname, "reason": "agent_too_old", "need": wuBulkMinAgent, "have": a.AgentVersion})
				continue
			}
			cmdID, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, a.ID, cmdType, payload, 6*time.Hour, &uid, &uid)
			if e != nil {
				skipped = append(skipped, map[string]any{"agent_id": a.ID, "hostname": a.Hostname, "reason": e.Error()})
				continue
			}
			queued = append(queued, wuBulkQueued{AgentID: a.ID, Hostname: a.Hostname, CommandID: cmdID})
		}
		return audit.Entry{Action: "updates.bulk_" + cmdType, ObjectType: "update_bulk", ObjectID: "",
			Details: map[string]any{"scope": scope, "queued": len(queued), "skipped": len(skipped), "allow_reboot": req.AllowReboot}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if queued == nil {
		queued = []wuBulkQueued{}
	}
	if skipped == nil {
		skipped = []map[string]any{}
	}
	note := "Zlecono " + cmdType + " dla " + strconv.Itoa(len(queued)) + " host(ów)."
	if len(skipped) > 0 {
		note += " Pominięto: " + strconv.Itoa(len(skipped)) + "."
	}
	writeJSON(w, 200, map[string]any{"ok": true, "type": cmdType, "scope": scope, "queued": queued, "skipped": skipped, "note": note})
}

func (s *Server) handleUpdatePlans(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	list, err := s.Store.ListUpdatePlans(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": nz(list), "window": map[string]string{"start": MaintenanceStart, "end": MaintenanceEnd, "tz": "Europe/Warsaw"}})
}

func (s *Server) handleAgentBranchAssign(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		BranchID string `json:"branch_id"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	branchID := strings.TrimSpace(req.BranchID)
	if branchID != "" && !reUUID.MatchString(branchID) {
		writeErr(w, 400, "bad_branch", "Nieprawidłowy oddział.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var host string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var err error
		host, err = store.SetAgentBranchTx(r.Context(), tx, id, branchID)
		if err != nil {
			if strings.Contains(err.Error(), "branch does not belong") {
				return audit.Entry{}, userErr{400, "bad_branch", "Oddział nie należy do klienta agenta."}
			}
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "agent.branch_assign", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"hostname": host, "branch_id": branchID}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "hostname": host, "branch_id": branchID})
}

func (s *Server) handleUpdatePlanCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentIDs    []string `json:"agent_ids"`
		Mode        string   `json:"mode"`
		KBFilter    string   `json:"kb_filter"`
		WindowDate  string   `json:"window_date"`
		WindowStart string   `json:"window_start"`
		WindowEnd   string   `json:"window_end"`
		AllowReboot bool     `json:"allow_reboot"`
		Note        string   `json:"note"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Mode != "scan" && req.Mode != "dry_run" && req.Mode != "install" {
		writeErr(w, 400, "bad_mode", "Tryb: scan, dry_run lub install.")
		return
	}
	if len(req.AgentIDs) == 0 || len(req.AgentIDs) > 500 {
		writeErr(w, 400, "bad_agents", "Wybierz co najmniej jednego agenta.")
		return
	}
	for _, id := range req.AgentIDs {
		if !reUUID.MatchString(id) {
			writeErr(w, 400, "bad_agents", "Nieprawidłowy identyfikator agenta.")
			return
		}
	}
	if !validDate(req.WindowDate, s.now()) {
		writeErr(w, 400, "bad_date", "Nieprawidłowa data okna (dziś lub później, maks. 3 miesiące).")
		return
	}
	if !ValidServiceWindow(req.WindowStart, req.WindowEnd) {
		writeErr(w, 400, "outside_window", "Podaj poprawne okno serwisowe (HH:MM–HH:MM, start≠koniec, maks. 12 h; Europe/Warsaw).")
		return
	}
	if req.Mode != "install" {
		req.AllowReboot = false
	}
	kb := strings.TrimSpace(req.KBFilter)
	if len(kb) > 300 || !regexp.MustCompile(`^[A-Za-z0-9, ]*$`).MatchString(kb) {
		writeErr(w, 400, "bad_kb", "Filtr KB: lista numerów KB oddzielonych przecinkami.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var n int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM agents WHERE id = ANY($1::uuid[]) AND status <> 'revoked'`, req.AgentIDs).Scan(&n); err != nil {
			return audit.Entry{}, err
		}
		if n != len(req.AgentIDs) {
			return audit.Entry{}, userErr{400, "bad_agents", "Część agentów nie istnieje lub jest odwołana."}
		}
		err := tx.QueryRow(r.Context(), `INSERT INTO update_plans (mode, agent_ids, kb_filter, window_date, window_start, window_end, allow_reboot, requested_by, note)
			VALUES ($1,$2::uuid[],$3,$4::date,$5::time,$6::time,$7,$8,$9) RETURNING id::text`,
			req.Mode, req.AgentIDs, kb, req.WindowDate, req.WindowStart, req.WindowEnd, req.AllowReboot, current(r).User.ID, trunc(strings.TrimSpace(req.Note), 500)).Scan(&id)
		return audit.Entry{Action: "update_plan.create", ObjectType: "update_plan", ObjectID: id,
			Details: map[string]any{"mode": req.Mode, "agents": len(req.AgentIDs), "window": req.WindowDate + " " + req.WindowStart + "-" + req.WindowEnd, "allow_reboot": req.AllowReboot}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]string{"id": id, "status": "pending_confirm"})
}

func (s *Server) handleUpdatePlanAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var req struct {
			TOTPCode string `json:"totp_code"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !reUUID.MatchString(id) {
			writeErr(w, 404, "not_found", "Nie znaleziono planu.")
			return
		}
		if action == "confirm" && !s.reauth(w, r, req.TOTPCode) {
			return
		}
		err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
			var q string
			if action == "confirm" {
				q = `UPDATE update_plans SET status='scheduled', confirmed_by=$2, confirmed_at=now() WHERE id=$1 AND status='pending_confirm'`
			} else {
				q = `UPDATE update_plans SET status='cancelled' WHERE id=$1 AND status IN ('pending_confirm','scheduled') AND $2::uuid IS NOT NULL`
			}
			tag, err := tx.Exec(r.Context(), q, id, current(r).User.ID)
			if err == nil && tag.RowsAffected() == 0 {
				err = userErr{409, "bad_state", "Plan nie jest w stanie pozwalającym na tę operację."}
			}
			return audit.Entry{Action: "update_plan." + action, ObjectType: "update_plan", ObjectID: id}, err
		})
		if err != nil {
			s.txErr(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}
}

// ---------- agent OTA ----------

func (s *Server) handleAgentUpdates(w http.ResponseWriter, r *http.Request) {
	rel, err := s.Store.ListReleases(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	pol, err := s.Store.ListPolicies(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	tid, bid := requestScope(r)
	agents, err := s.Store.ListAgents(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if tid != "" {
		filtered := make([]store.Policy, 0, len(pol))
		for _, p := range pol {
			if p.TenantID == tid {
				filtered = append(filtered, p)
			}
		}
		pol = filtered
	}
	pkgLatest := s.annotateOutdatedFromPackage(agents)
	latest, _ := s.Store.LatestRelease(r.Context())
	if store.CompareVersions(pkgLatest, latest) > 0 {
		latest = pkgLatest
	}
	writeJSON(w, 200, map[string]any{"releases": nz(rel), "policies": nz(pol), "matrix": nz(agents), "latest": latest,
		"package_latest": pkgLatest,
		"note":           "OTA: podpis wydawcy (ZIP.sig) + podpisane komendy self_update; z panelu: Aktualizuj / Aktualizuj wymagających; rollout canary→staged→full z rollbackiem n-1."})
}

func (s *Server) handlePolicyPut(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	var req struct {
		MinAgentVersion string `json:"min_agent_version"`
		Channel         string `json:"channel"`
		TOTPCode        string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(tenant) {
		writeErr(w, 404, "not_found", "Nie znaleziono klienta.")
		return
	}
	if !reVersion.MatchString(req.MinAgentVersion) {
		writeErr(w, 400, "bad_version", "Wersja w formacie X.Y.Z.")
		return
	}
	if req.Channel != "stable" && req.Channel != "canary" {
		writeErr(w, 400, "bad_channel", "Kanał: stable lub canary.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `INSERT INTO tenant_agent_policy (tenant_id, min_agent_version, channel) SELECT id, $2, $3 FROM tenants WHERE id=$1
			ON CONFLICT (tenant_id) DO UPDATE SET min_agent_version=EXCLUDED.min_agent_version, channel=EXCLUDED.channel`, tenant, req.MinAgentVersion, req.Channel)
		if err == nil && tag.RowsAffected() == 0 {
			err = store.ErrNotFound
		}
		return audit.Entry{Action: "agent_policy.update", ObjectType: "tenant", ObjectID: tenant, Details: map[string]any{"min_agent_version": req.MinAgentVersion, "channel": req.Channel}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- restore ----------

func (s *Server) handleRestorePlans(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	list, err := s.Store.ListRestorePlans(r.Context(), tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	jobs, err := s.Store.ListBackupJobs(r.Context(), tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": nz(list), "jobs": nz(jobs), "required_approvals": 2})
}

func (s *Server) handleRestoreCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JobID            string `json:"job_id"`
		RecoveryPointRef string `json:"recovery_point_ref"`
		TargetMode       string `json:"target_mode"`
		TargetHost       string `json:"target_host"`
		RecoveryJobID    string `json:"recovery_job_id"`
		WindowDate       string `json:"window_date"`
		WindowStart      string `json:"window_start"`
		WindowEnd        string `json:"window_end"`
		Justification    string `json:"justification"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(req.JobID) {
		writeErr(w, 400, "bad_job", "Wybierz job kopii.")
		return
	}
	rp := strings.TrimSpace(req.RecoveryPointRef)
	if rp == "" || len(rp) > 200 {
		writeErr(w, 400, "bad_point", "Podaj punkt przywracania (np. data/godzina lub identyfikator z Nakivo).")
		return
	}
	if req.TargetMode != "original" && req.TargetMode != "alternate" {
		writeErr(w, 400, "bad_target", "Cel: original lub alternate.")
		return
	}
	th := strings.TrimSpace(req.TargetHost)
	if req.TargetMode == "alternate" && (th == "" || len(th) > 128) {
		writeErr(w, 400, "bad_target", "Podaj host docelowy dla przywracania alternatywnego.")
		return
	}
	if !validDate(req.WindowDate, s.now()) {
		writeErr(w, 400, "bad_date", "Nieprawidłowa data okna (dziś lub później, maks. 3 miesiące).")
		return
	}
	if !ValidServiceWindow(req.WindowStart, req.WindowEnd) {
		writeErr(w, 400, "outside_window", "Podaj poprawne okno serwisowe (HH:MM–HH:MM, start≠koniec, maks. 12 h; Europe/Warsaw).")
		return
	}
	just := strings.TrimSpace(req.Justification)
	if len([]rune(just)) < 10 || len([]rune(just)) > 1000 {
		writeErr(w, 400, "bad_justification", "Uzasadnienie: 10–1000 znaków (np. numer zgłoszenia, powód).")
		return
	}
	var id string
	target := map[string]any{"mode": req.TargetMode, "host": th}
	if rj := strings.TrimSpace(req.RecoveryJobID); rj != "" {
		target["recovery_job_id"] = rj
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `INSERT INTO restore_plans (job_id, recovery_point_ref, target, window_date, window_start, window_end, justification, requested_by)
			VALUES ($1,$2,$3,$4::date,$5::time,$6::time,$7,$8) RETURNING id::text`,
			req.JobID, rp, target, req.WindowDate, req.WindowStart, req.WindowEnd, just, current(r).User.ID).Scan(&id)
		if err != nil && strings.Contains(err.Error(), "foreign key") {
			return audit.Entry{}, userErr{400, "bad_job", "Job nie istnieje."}
		}
		return audit.Entry{Action: "restore_plan.create", ObjectType: "restore_plan", ObjectID: id,
			Details: map[string]any{"job_id": req.JobID, "point": rp, "target": req.TargetMode, "window": req.WindowDate + " " + req.WindowStart + "-" + req.WindowEnd}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]string{"id": id, "status": "pending_approval"})
}

func (s *Server) handleRestoreDecision(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var req struct {
			TOTPCode string `json:"totp_code"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !reUUID.MatchString(id) {
			writeErr(w, 404, "not_found", "Nie znaleziono planu.")
			return
		}
		if !s.reauth(w, r, req.TOTPCode) {
			return
		}
		me := current(r).User.ID
		var newStatus string
		err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
			var status, requester, a1 string
			err := tx.QueryRow(r.Context(), `SELECT status, requested_by::text, COALESCE(approved_by_1::text,'') FROM restore_plans WHERE id=$1 FOR UPDATE`, id).Scan(&status, &requester, &a1)
			if errors.Is(err, pgx.ErrNoRows) {
				return audit.Entry{}, store.ErrNotFound
			} else if err != nil {
				return audit.Entry{}, err
			}
			if status != "pending_approval" {
				return audit.Entry{}, userErr{409, "bad_state", "Plan nie oczekuje na decyzję."}
			}
			if !approve {
				newStatus = "rejected"
				_, err = tx.Exec(r.Context(), `UPDATE restore_plans SET status='rejected', rejected_by=$2 WHERE id=$1`, id, me)
				return audit.Entry{Action: "restore_plan.reject", ObjectType: "restore_plan", ObjectID: id}, err
			}
			if requester == me {
				return audit.Entry{}, userErr{403, "four_eyes", "Zasada dwóch par oczu: nie możesz zatwierdzić własnego planu."}
			}
			if a1 == me {
				return audit.Entry{}, userErr{403, "four_eyes", "Już zatwierdziłeś ten plan — wymagany drugi, inny administrator."}
			}
			if a1 == "" {
				newStatus = "pending_approval"
				_, err = tx.Exec(r.Context(), `UPDATE restore_plans SET approved_by_1=$2 WHERE id=$1`, id, me)
			} else {
				newStatus = "approved"
				_, err = tx.Exec(r.Context(), `UPDATE restore_plans SET approved_by_2=$2, status='approved' WHERE id=$1`, id, me)
			}
			return audit.Entry{Action: "restore_plan.approve", ObjectType: "restore_plan", ObjectID: id, Details: map[string]any{"stage": map[bool]int{true: 1, false: 2}[a1 == ""], "status": newStatus}}, err
		})
		if err != nil {
			s.txErr(w, r, err)
			return
		}
		note := "Oczekuje na drugą akceptację."
		if newStatus == "approved" {
			note = "Zatwierdzony — wykonanie przez API Nakivo automatycznie w oknie serwisowym."
		} else if newStatus == "rejected" {
			note = "Plan odrzucony."
		}
		writeJSON(w, 200, map[string]any{"ok": true, "status": newStatus, "note": note})
	}
}
