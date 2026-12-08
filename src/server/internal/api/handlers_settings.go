package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	o, err := s.Store.RealOverview(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	o.Demo = s.Cfg.DemoData
	writeJSON(w, 200, o)
}

func (s *Server) handleAllowList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAllow(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": list, "your_ip": clientIP(r), "cache_ttl_sec": int(AllowlistCacheTTL.Seconds())})
}

// ValidateAllowPrefix rejects overly broad rules (allowlist must never be open to the world).
func ValidateAllowPrefix(p netip.Prefix) error {
	if p.Addr().Is4() && p.Bits() < 8 {
		return fmt.Errorf("zakres %s jest zbyt szeroki (minimum /8 dla IPv4)", p)
	}
	if p.Addr().Is6() && p.Bits() < 16 {
		return fmt.Errorf("zakres %s jest zbyt szeroki (minimum /16 dla IPv6)", p)
	}
	return nil
}

func (s *Server) handleAllowAdd(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	var req struct {
		Scope       string `json:"scope"`
		CIDR        string `json:"cidr"`
		Description string `json:"description"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Scope != "panel" && req.Scope != "agent" {
		writeErr(w, 400, "bad_scope", "Zakres musi być 'panel' lub 'agent'.")
		return
	}
	p, err := ipallow.ParseCIDR(req.CIDR)
	if err == nil {
		err = ValidateAllowPrefix(p)
	}
	if err != nil {
		writeErr(w, 400, "bad_cidr", err.Error())
		return
	}
	desc := strings.TrimSpace(req.Description)
	if len([]rune(desc)) > 200 {
		writeErr(w, 400, "bad_description", "Opis może mieć maksymalnie 200 znaków.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		s.audit(r, c.User.ID, "ip_allowlist.add", "ip_allowlist", p.String(), "denied", map[string]any{"reason": "reauth_failed", "scope": req.Scope})
		return
	}
	var id string
	err = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		var err error
		if id, err = store.AddAllowTx(r.Context(), tx, req.Scope, p, desc, c.User.ID); err != nil {
			return err
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: c.User.ID, IP: clientIP(r), Action: "ip_allowlist.add",
			ObjectType: "ip_allowlist", ObjectID: id, Result: "ok", Details: map[string]any{"scope": req.Scope, "cidr": p.String(), "description": desc}})
	})
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	s.PanelGuard.Invalidate()
	s.AgentGuard.Invalidate()
	writeJSON(w, 201, map[string]string{"id": id, "cidr": p.String()})
}

var errLockout = errors.New("lockout")

func (s *Server) handleAllowDelete(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		s.audit(r, c.User.ID, "ip_allowlist.delete", "ip_allowlist", id, "denied", map[string]any{"reason": "reauth_failed"})
		return
	}
	me := ipallow.FromContext(r.Context())
	var deleted *store.AllowEntry
	err := pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		e, err := store.GetAllowTx(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := store.DeleteAllowTx(r.Context(), tx, id); err != nil {
			return err
		}
		if e.Scope == "panel" {
			rest, err := store.AllowPrefixesTx(r.Context(), tx, "panel")
			if err != nil {
				return err
			}
			if !ipallow.NewMatcher(rest).Contains(me) {
				return errLockout
			}
		}
		deleted = e
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: c.User.ID, IP: clientIP(r), Action: "ip_allowlist.delete",
			ObjectType: "ip_allowlist", ObjectID: id, Result: "ok", Details: map[string]any{"scope": e.Scope, "cidr": e.CIDR}})
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 404, "not_found", "Nie znaleziono wpisu.")
		return
	case errors.Is(err, errLockout):
		s.audit(r, c.User.ID, "ip_allowlist.delete", "ip_allowlist", id, "denied", map[string]any{"reason": "would_lock_out_requester"})
		writeErr(w, 409, "would_lock_out", "Usunięcie tego wpisu odcięłoby Twój bieżący adres IP ("+me.String()+"). Dodaj najpierw inny wpis obejmujący ten adres.")
		return
	case err != nil:
		s.internalErr(w, r, err)
		return
	}
	s.PanelGuard.Invalidate()
	s.AgentGuard.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "cidr": deleted.CIDR})
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if users == nil {
		users = []store.User{}
	}
	writeJSON(w, 200, map[string]any{"items": users})
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		TenantID    string `json:"tenant_id"`
		BranchID    string `json:"branch_id"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	email := normEmail(req.Email)
	if !validEmail(email) {
		writeErr(w, 400, "bad_email", "Nieprawidłowy adres e-mail.")
		return
	}
	if !auth.ValidRole(req.Role) {
		writeErr(w, 400, "bad_role", "Nieprawidłowa rola.")
		return
	}
	name := strings.TrimSpace(req.DisplayName)
	if len([]rune(name)) > 100 {
		writeErr(w, 400, "bad_name", "Nazwa jest za długa.")
		return
	}
	tenantID, branchID := strings.TrimSpace(req.TenantID), strings.TrimSpace(req.BranchID)
	if auth.IsClientRole(req.Role) {
		if !reUUID.MatchString(tenantID) {
			writeErr(w, 400, "bad_tenant", "Konto klienta wymaga przypisanego klienta (tenant).")
			return
		}
		if branchID != "" {
			if !reUUID.MatchString(branchID) {
				writeErr(w, 400, "bad_branch", "Nieprawidłowy oddział.")
				return
			}
			ok, err := s.Store.BranchBelongsToTenant(r.Context(), branchID, tenantID)
			if err != nil {
				s.internalErr(w, r, err)
				return
			}
			if !ok {
				writeErr(w, 400, "bad_branch", "Oddział nie należy do wybranego klienta.")
				return
			}
		}
	} else {
		tenantID, branchID = "", ""
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	pw := auth.GeneratePassword(20)
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	var id string
	err = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		var err error
		if id, err = store.CreateUserTx(r.Context(), tx, email, name, req.Role, hash, tenantID, branchID); err != nil {
			return err
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: c.User.ID, IP: clientIP(r), Action: "user.create",
			ObjectType: "user", ObjectID: id, Result: "ok", Details: map[string]any{"email": email, "role": req.Role, "tenant_id": tenantID, "branch_id": branchID}})
	})
	if err != nil {
		if strings.Contains(err.Error(), "users_email_key") {
			writeErr(w, 409, "exists", "Użytkownik o tym adresie już istnieje.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	tenantHint := ""
	if tenantID != "" {
		tenantHint = tenantID
		var tname string
		if err := s.Store.DB.QueryRow(r.Context(), `SELECT name FROM tenants WHERE id=$1`, tenantID).Scan(&tname); err == nil && strings.TrimSpace(tname) != "" {
			tenantHint = strings.TrimSpace(tname)
		}
	}
	sent, mailErr := s.sendAccountCredentialsEmail(r.Context(), r, email, name, pw, req.Role, tenantHint, "create")
	out := map[string]any{"id": id, "email": email, "one_time_password": pw, "email_sent": sent}
	if mailErr != nil {
		out["email_error"] = mailErr.Error()
		s.audit(r, c.User.ID, "user.invite_email", "user", id, "error", map[string]any{"email": email, "error": mailErr.Error()})
	} else if sent {
		s.audit(r, c.User.ID, "user.invite_email", "user", id, "ok", map[string]any{"email": email})
	} else if auth.IsClientRole(req.Role) {
		out["email_error"] = "SMTP serwera wyłączony lub nieukonfigurowany — hasło pokazane tylko tutaj."
	}
	writeJSON(w, 201, out)
}

func (s *Server) handleUserPatch(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	id := chi.URLParam(r, "id")
	var req struct {
		Disabled        *bool    `json:"disabled"`
		ResetMFA        bool     `json:"reset_mfa"`
		ResetPassword   bool     `json:"reset_password"`
		WindowsAccounts []string `json:"windows_accounts"`
		SetWindowsAccts bool     `json:"-"`
		TOTPCode        string   `json:"totp_code"`
	}
	var raw map[string]json.RawMessage
	if !decode(w, r, &raw) {
		return
	}
	if v, ok := raw["totp_code"]; ok {
		_ = json.Unmarshal(v, &req.TOTPCode)
	}
	if v, ok := raw["disabled"]; ok {
		var d bool
		if err := json.Unmarshal(v, &d); err == nil {
			req.Disabled = &d
		}
	}
	if v, ok := raw["reset_mfa"]; ok {
		_ = json.Unmarshal(v, &req.ResetMFA)
	}
	if v, ok := raw["reset_password"]; ok {
		_ = json.Unmarshal(v, &req.ResetPassword)
	}
	if v, ok := raw["windows_accounts"]; ok {
		req.SetWindowsAccts = true
		_ = json.Unmarshal(v, &req.WindowsAccounts)
	}
	selfAccountsOnly := id == c.User.ID && req.SetWindowsAccts && req.Disabled == nil && !req.ResetMFA && !req.ResetPassword
	if id == c.User.ID && !selfAccountsOnly {
		writeErr(w, 400, "self_change", "Nie możesz wyłączyć, zresetować MFA ani hasła własnego konta z panelu.")
		return
	}
	if req.Disabled == nil && !req.ResetMFA && !req.ResetPassword && !req.SetWindowsAccts {
		writeErr(w, 400, "bad_request", "Brak zmian.")
		return
	}
	target, err := s.Store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "not_found", "Nie znaleziono użytkownika.")
		return
	} else if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if req.SetWindowsAccts {
		cleaned := make([]string, 0, len(req.WindowsAccounts))
		seen := map[string]struct{}{}
		for _, a := range req.WindowsAccounts {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			if len([]rune(a)) > 120 {
				writeErr(w, 400, "bad_account", "Konto Windows zbyt długie (max 120).")
				return
			}
			key := strings.ToLower(a)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			cleaned = append(cleaned, a)
			if len(cleaned) > 16 {
				writeErr(w, 400, "bad_account", "Maksymalnie 16 kont Windows.")
				return
			}
		}
		req.WindowsAccounts = cleaned
	}
	var newPassword string
	if req.ResetPassword {
		newPassword = auth.GeneratePassword(20)
	}
	err = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		details := map[string]any{"email": target.Email}
		if req.Disabled != nil {
			if err := store.SetDisabledTx(r.Context(), tx, id, *req.Disabled); err != nil {
				return err
			}
			details["disabled"] = *req.Disabled
		}
		if req.ResetMFA {
			if err := store.ResetMFATx(r.Context(), tx, id); err != nil {
				return err
			}
			details["reset_mfa"] = true
		}
		if req.ResetPassword {
			hash, err := auth.HashPassword(newPassword)
			if err != nil {
				return err
			}
			if err := store.SetPasswordTx(r.Context(), tx, id, hash, true); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
				return err
			}
			details["reset_password"] = true
		}
		if req.SetWindowsAccts {
			if err := store.SetWindowsAccountsTx(r.Context(), tx, id, req.WindowsAccounts); err != nil {
				return err
			}
			details["windows_accounts"] = req.WindowsAccounts
		}
		action := "user.update"
		if req.ResetPassword && req.Disabled == nil && !req.ResetMFA && !req.SetWindowsAccts {
			action = "user.reset_password"
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: c.User.ID, IP: clientIP(r), Action: action,
			ObjectType: "user", ObjectID: id, Result: "ok", Details: details})
	})
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	out := map[string]any{"ok": true}
	if req.ResetPassword {
		tenantHint := strings.TrimSpace(target.TenantName)
		if tenantHint == "" {
			tenantHint = target.TenantID
		}
		sent, mailErr := s.sendAccountCredentialsEmail(r.Context(), r, target.Email, target.DisplayName, newPassword, target.Role, tenantHint, "reset")
		out["one_time_password"] = newPassword
		out["email_sent"] = sent
		if mailErr != nil {
			out["email_error"] = mailErr.Error()
			s.audit(r, c.User.ID, "user.invite_email", "user", id, "error", map[string]any{"email": target.Email, "error": mailErr.Error(), "reason": "password_reset"})
		} else if sent {
			s.audit(r, c.User.ID, "user.invite_email", "user", id, "ok", map[string]any{"email": target.Email, "reason": "password_reset"})
		} else {
			out["email_error"] = "SMTP serwera wyłączony lub nieukonfigurowany — hasło pokazane tylko tutaj."
		}
	}
	writeJSON(w, 200, out)
}

func validEmail(e string) bool {
	if len(e) < 3 || len(e) > 254 || strings.ContainsAny(e, " \t\r\n<>\"") {
		return false
	}
	at := strings.LastIndex(e, "@")
	return at > 0 && at < len(e)-1 && strings.Contains(e[at:], ".")
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	items, err := s.Audit.List(r.Context(), limit, before)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	type row struct {
		Seq        int64          `json:"seq"`
		TS         time.Time      `json:"ts"`
		ActorType  string         `json:"actor_type"`
		ActorID    string         `json:"actor_id"`
		IP         string         `json:"ip"`
		Action     string         `json:"action"`
		ObjectType string         `json:"object_type"`
		ObjectID   string         `json:"object_id"`
		Result     string         `json:"result"`
		Details    map[string]any `json:"details"`
		Hash       string         `json:"hash"`
	}
	out := make([]row, 0, len(items))
	for _, e := range items {
		out = append(out, row{e.Seq, e.TS, e.ActorType, e.ActorID, e.IP, e.Action, e.ObjectType, e.ObjectID, e.Result, e.Details, fmt.Sprintf("%x", e.Hash)})
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	res, err := s.Audit.VerifyAll(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	c := current(r)
	s.audit(r, c.User.ID, "audit.verify", "audit_log", "", map[bool]string{true: "ok", false: "error"}[res.OK], map[string]any{"count": res.Count})
	writeJSON(w, 200, res)
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	res, err := s.Audit.VerifyAll(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	var all []audit.Entry
	var before int64
	for {
		batch, err := s.Audit.List(r.Context(), 500, before)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if len(batch) == 0 {
			break
		}
		all = append(all, batch...)
		before = batch[len(batch)-1].Seq
		if len(all) > 200000 {
			break
		}
	}
	s.audit(r, c.User.ID, "audit.export", "audit_log", "", "ok", map[string]any{"count": len(all)})
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="arnet-audit-%s.json"`, s.now().UTC().Format("20060102-150405")))
	writeJSON(w, 200, map[string]any{"exported_at": s.now().UTC(), "verify": res, "hash_algorithm": "sha256(prev_hash || canonical_json(entry))", "entries": all})
}

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	v, _ := s.Store.SchemaVersion(r.Context())
	writeJSON(w, 200, map[string]any{"version": s.Version, "schema_version": v, "demo": s.Cfg.DemoData, "public_url": s.Cfg.PublicURL,
		"session_idle_min": SessionIdle.Minutes(), "session_max_h": SessionAbsolute.Hours(), "lockout_after": MaxFailedAttempts, "lockout_min": LockoutDuration.Minutes(),
		"agent_enrollment": s.CA != nil, "agent_ca_not_after": caNotAfter(s)})
}

// defaultPanelOptions mirrors Ar-Net Main → Options tabs (without HelpDesk).
func defaultPanelOptions() map[string]any {
	return map[string]any{
		"general": map[string]any{
			"tree_device_status":   true,
			"tree_alerts":          true,
			"logout_idle_enabled":  true,
			"logout_idle_min":      15, // soft UI preference; hard limit still from server session config
		},
		"monitoring": map[string]any{
			"tcp_services":          []any{"22", "80", "443", "445", "3389", "161", "9100"},
			"detect_all_interfaces": true,
			"dns_resolve_minutes":   15,
			"max_agent_inbound":     50,
		},
		"maintenance": map[string]any{
			"retain_activity_days":    90,
			"retain_screenshots_days": 30,
			"retain_alerts_days":      180,
			"retain_audit_days":       365,
			"auto_backup_note":        "Użyj arnetctl backup / systemd timer arnet-backup.",
		},
		"block_messages": map[string]any{
			"website_html":      "", // empty → agent default; tenant activity_policies.block_page_html overrides when set
			"app_message":       "Uruchomienie tej aplikacji zostało zablokowane przez administratora.",
			"dataguard_message": "Operacja na nośniku zewnętrznym została zablokowana przez administratora (DataGuard).",
			"file_ext_message":  "Pobranie pliku o tym rozszerzeniu zostało zablokowane przez administratora.",
		},
		"user_activity": map[string]any{
			"local_networks": []any{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			"proxy_ports":    "8080,3128,8888",
			"app_groups":     []any{},
			"domain_groups":  []any{},
		},
		"agent_ui": map[string]any{
			"tray_mode":              "always", // always | alarms | minimized
			"show_tray":              true,
			"minimize_to_tray":       true,
			"show_monitoring_notice": true,
			"allow_mute_notice":      false,
			"show_remote_balloon":    true,
			"show_block_toasts":      true,
			"notice_text_pl":         "Ta stacja jest monitorowana przez Ar-Net Control Panel. Aktywność, WWW, aplikacje, USB i zdalny dostęp mogą być rejestrowane.",
		},
		"inventory": map[string]any{
			"exclude_paths": []any{
				`C:\Windows\WinSxS`,
				`C:\Windows\Installer`,
				`C:\$Recycle.Bin`,
			},
			"extension_categories": []any{
				map[string]any{"name": "Dokumenty", "exts": ".doc,.docx,.xls,.xlsx,.ppt,.pptx,.pdf,.odt"},
				map[string]any{"name": "Archiwa", "exts": ".zip,.rar,.7z,.tar,.gz"},
			},
		},
	}
}

func mergePanelOptions(stored map[string]any) map[string]any {
	out := defaultPanelOptions()
	if stored == nil {
		return out
	}
	for k, v := range stored {
		if m, ok := v.(map[string]any); ok {
			base, _ := out[k].(map[string]any)
			if base == nil {
				out[k] = m
				continue
			}
			for kk, vv := range m {
				base[kk] = vv
			}
			out[k] = base
			continue
		}
		out[k] = v
	}
	return out
}

func (s *Server) loadPanelOptions(ctx context.Context) (map[string]any, error) {
	var raw []byte
	err := s.Store.DB.QueryRow(ctx, `SELECT data FROM panel_options WHERE id=1`).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return defaultPanelOptions(), nil
		}
		// Table may not exist yet on old deploys mid-migration.
		if strings.Contains(err.Error(), "panel_options") {
			return defaultPanelOptions(), nil
		}
		return nil, err
	}
	var stored map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &stored)
	}
	return mergePanelOptions(stored), nil
}

func (s *Server) handlePanelOptionsGet(w http.ResponseWriter, r *http.Request) {
	opts, err := s.loadPanelOptions(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"options": opts,
		"option_tabs": []string{"ogólne", "monitorowanie", "akcje", "konserwacja", "komunikaty blokady", "agent/tray", "aktywność użytkowników", "skaner plików", "zasoby"},
		"note":        "Ustawienia panelu Ar-Net (Główne → Opcje). HelpDesk i Auth/IP — osobne moduły. File-scan policy: /inventory/file-scan-policy.",
	})
}

func (s *Server) handlePanelOptionsPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Options  map[string]any `json:"options"`
		TOTPCode string         `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if req.Options == nil {
		writeErr(w, 400, "bad_request", "Brak options.")
		return
	}
	merged := mergePanelOptions(req.Options)
	raw, err := json.Marshal(merged)
	if err != nil {
		writeErr(w, 400, "bad_request", "Nieprawidłowy JSON opcji.")
		return
	}
	if len(raw) > 512<<10 {
		writeErr(w, 400, "too_large", "Opcje za duże (max 512 KiB).")
		return
	}
	uid := current(r).User.ID
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `
			INSERT INTO panel_options (id, data, updated_at, updated_by)
			VALUES (1, $1::jsonb, now(), $2::uuid)
			ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, updated_at=now(), updated_by=EXCLUDED.updated_by`,
			raw, uid)
		return audit.Entry{Action: "panel_options.put", ObjectType: "panel_options", ObjectID: "1",
			Details: map[string]any{"bytes": len(raw)}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "options": merged})
}

func caNotAfter(s *Server) any {
	if s.CA == nil {
		return nil
	}
	return s.CA.Cert.NotAfter
}
