package api

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

var reSlug = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func (s *Server) handleClientsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := tenantScope(current(r).User)
	if tid != "" {
		// Client portal: only own tenant summary.
		all, err := s.Store.ListTenantDetails(r.Context())
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		var mine []store.TenantDetail
		for _, t := range all {
			if t.ID == tid {
				mine = append(mine, t)
				break
			}
		}
		branches, err := s.Store.ListBranches(r.Context(), tid)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"clients": nz(mine), "branches": nz(branches)})
		return
	}
	clients, err := s.Store.ListTenantDetails(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	branches, err := s.Store.ListBranches(r.Context(), "")
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"clients": nz(clients), "branches": nz(branches)})
}

func (s *Server) handleClientCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Slug     string `json:"slug"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa klienta jest wymagana.")
		return
	}
	slug := strings.TrimSpace(strings.ToLower(req.Slug))
	if slug == "" {
		var err error
		slug, err = s.Store.UniqueTenantSlug(r.Context(), name)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
	}
	if !reSlug.MatchString(slug) || len(slug) > 48 {
		writeErr(w, 400, "bad_slug", "Slug: małe litery, cyfry i myślniki (max 48).")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var err error
		id, err = store.CreateTenantTx(r.Context(), tx, name, slug)
		return audit.Entry{Action: "tenant.create", ObjectType: "tenant", ObjectID: id, Details: map[string]any{"name": name, "slug": slug}}, err
	})
	if err != nil {
		if strings.Contains(err.Error(), "tenants_slug_key") {
			writeErr(w, 409, "exists", "Klient o tym slug już istnieje.")
			return
		}
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id, "slug": slug})
}

func (s *Server) handleClientPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono klienta.")
		return
	}
	var req struct {
		Name     string `json:"name"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa klienta jest wymagana.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := store.UpdateTenantTx(r.Context(), tx, id, name)
		return audit.Entry{Action: "tenant.update", ObjectType: "tenant", ObjectID: id, Details: map[string]any{"name": name}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleBranchCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Name     string `json:"name"`
		Code     string `json:"code"`
		City     string `json:"city"`
		Address  string `json:"address"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(req.TenantID) {
		writeErr(w, 400, "bad_tenant", "Wybierz klienta.")
		return
	}
	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa oddziału jest wymagana.")
		return
	}
	code := cleanText(req.Code, 32)
	city := cleanText(req.City, 80)
	address := cleanText(req.Address, 200)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var err error
		id, err = store.CreateBranchTx(r.Context(), tx, req.TenantID, name, code, city, address)
		return audit.Entry{Action: "branch.create", ObjectType: "branch", ObjectID: id,
			Details: map[string]any{"tenant_id": req.TenantID, "name": name}}, err
	})
	if err != nil {
		if strings.Contains(err.Error(), "branches_tenant_id_name_key") {
			writeErr(w, 409, "exists", "Oddział o tej nazwie już istnieje u klienta.")
			return
		}
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleBranchPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono oddziału.")
		return
	}
	var req struct {
		Name     string `json:"name"`
		Code     string `json:"code"`
		City     string `json:"city"`
		Address  string `json:"address"`
		Enabled  *bool  `json:"enabled"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa oddziału jest wymagana.")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := store.UpdateBranchTx(r.Context(), tx, id, name, cleanText(req.Code, 32), cleanText(req.City, 80), cleanText(req.Address, 200), enabled)
		return audit.Entry{Action: "branch.update", ObjectType: "branch", ObjectID: id, Details: map[string]any{"name": name, "enabled": enabled}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleClientUserCreate(w http.ResponseWriter, r *http.Request) {
	// Convenience wrapper: always creates role=client under a tenant.
	c := current(r)
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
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
	if !reUUID.MatchString(req.TenantID) {
		writeErr(w, 400, "bad_tenant", "Wybierz klienta.")
		return
	}
	branchID := strings.TrimSpace(req.BranchID)
	if branchID != "" {
		if !reUUID.MatchString(branchID) {
			writeErr(w, 400, "bad_branch", "Nieprawidłowy oddział.")
			return
		}
		ok, err := s.Store.BranchBelongsToTenant(r.Context(), branchID, req.TenantID)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if !ok {
			writeErr(w, 400, "bad_branch", "Oddział nie należy do wybranego klienta.")
			return
		}
	}
	name := strings.TrimSpace(req.DisplayName)
	if len([]rune(name)) > 100 {
		writeErr(w, 400, "bad_name", "Nazwa jest za długa.")
		return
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
		if id, err = store.CreateUserTx(r.Context(), tx, email, name, auth.RoleClient, hash, req.TenantID, branchID); err != nil {
			return err
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: c.User.ID, IP: clientIP(r), Action: "user.create",
			ObjectType: "user", ObjectID: id, Result: "ok", Details: map[string]any{"email": email, "role": auth.RoleClient, "tenant_id": req.TenantID, "branch_id": branchID}})
	})
	if err != nil {
		if strings.Contains(err.Error(), "users_email_key") {
			writeErr(w, 409, "exists", "Użytkownik o tym adresie już istnieje.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	tenantHint := req.TenantID
	var tname string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT name FROM tenants WHERE id=$1`, req.TenantID).Scan(&tname); err == nil && strings.TrimSpace(tname) != "" {
		tenantHint = strings.TrimSpace(tname)
	}
	sent, mailErr := s.sendAccountCredentialsEmail(r.Context(), r, email, name, pw, auth.RoleClient, tenantHint, "create")
	out := map[string]any{"id": id, "email": email, "one_time_password": pw, "role": auth.RoleClient, "email_sent": sent}
	if mailErr != nil {
		out["email_error"] = mailErr.Error()
		s.audit(r, c.User.ID, "user.invite_email", "user", id, "error", map[string]any{"email": email, "error": mailErr.Error()})
	} else if sent {
		s.audit(r, c.User.ID, "user.invite_email", "user", id, "ok", map[string]any{"email": email})
	} else {
		out["email_error"] = "SMTP serwera wyłączony lub nieukonfigurowany — hasło pokazane tylko tutaj."
	}
	writeJSON(w, 201, out)
}
