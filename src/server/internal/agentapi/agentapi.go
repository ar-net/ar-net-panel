// Package agentapi implements the agent-facing API (/agent/v1) — phase F2.
//
// Transport: mTLS on :9443 (legacy :8443) is terminated by Caddy (client_auth verify_if_given,
// trust_pool = agent CA). Caddy forwards the SHA-256 fingerprint of the verified
// client certificate in X-Arnet-Client-Cert-Fingerprint; the header is honoured only
// from a trusted proxy address. When the backend itself terminates TLS (tests, native
// deployments) the peer certificate from r.TLS is used instead.
//
// Every authenticated request looks the fingerprint up in agent_certs ⨝ agents, so a
// revoked agent (or certificate) is rejected on its very next request (< 60 s, no cache).
//
// Endpoints (JSON, errors as {"error":{"code","message"}}):
//
//	POST /agent/v1/enroll              no client cert; one-time token + CSR → certificate
//	POST /agent/v1/heartbeat           mTLS
//	POST /agent/v1/inventory           mTLS
//	GET  /agent/v1/commands            mTLS (queue; F5 adds Ed25519 signatures + executors)
//	POST /agent/v1/commands/{id}/ack   mTLS
//	POST /agent/v1/commands/{id}/result mTLS
//	POST /agent/v1/telemetry           mTLS (gzip allowed, idempotent per batch_id)
//	POST /agent/v1/renew               mTLS, CSR → new certificate
//	GET  /agent/v1/update-check        mTLS, F2: always 204 (OTA rollout = F5)
//	GET  /agent/v1/update/{id}/artifact, POST /agent/v1/update/{id}/result — F5 (404 / 501)
package agentapi

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/agentpkg"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
	"github.com/ar-net/ar-net-panel/server/internal/pki"
	"github.com/ar-net/ar-net-panel/server/internal/remotedesk"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// Headers set by Caddy (overwritten on every request, never trusted from other peers).
const (
	HeaderFingerprint = "X-Arnet-Client-Cert-Fingerprint"
	HeaderSerial      = "X-Arnet-Client-Cert-Serial"
)

// Protocol constants.
const (
	HeartbeatInterval = 60 * time.Second
	OfflineAfter      = 3 * time.Minute // 3 missed heartbeats
	RenewBefore       = 14 * 24 * time.Hour
	MaxJSONBody       = 1 << 20 // 1 MiB (enroll, heartbeat, inventory, results)
	MaxTelemetryBody  = 8 << 20 // 8 MiB decompressed
	maxEventsPerBatch = 5000
)

// Handler serves /agent/v1.
type Handler struct {
	DB           *pgxpool.Pool
	CA           *pki.CA // nil => enroll/renew return 503 pki_not_configured
	Trusted      *ipallow.Matcher
	Version      string
	DistDir      string // Windows agent ZIP packages (self_update / package download)
	UploadDir    string // writable transfers (host-files / remote-files); downloads is often :ro
	CertValidity time.Duration
	Now          func() time.Time
	CmdSigner    *cmdsign.Signer // nil => commands queued without signature (rejected by modern agents)
	Remote       *remotedesk.Hub
	Relay        *remotedesk.RelayRegistry
	RelayEnabled bool

	natMu     sync.RWMutex
	behindNAT map[string]bool // agent UUID → self-reported behind_nat from heartbeat

	enrollRL *auth.RateLimiter
	agentRL  *auth.RateLimiter
	denyRL   *auth.RateLimiter
}

// New creates the handler.
func New(db *pgxpool.Pool, ca *pki.CA, trusted *ipallow.Matcher, version string) *Handler {
	return &Handler{DB: db, CA: ca, Trusted: trusted, Version: version, CertValidity: pki.DefaultValidity, Now: time.Now,
		enrollRL: auth.NewRateLimiter(10, time.Minute), agentRL: auth.NewRateLimiter(900, time.Minute), denyRL: auth.NewRateLimiter(1, time.Minute)}
}

// Mount registers the routes on r (r is already behind the agent IP allowlist).
func (h *Handler) Mount(r chi.Router) {
	r.Route("/agent/v1", func(r chi.Router) {
		r.Use(noStore)
		r.Post("/enroll", h.handleEnroll)
		r.Group(func(r chi.Router) {
			r.Use(h.authAgent)
			r.Post("/heartbeat", h.handleHeartbeat)
			r.Post("/inventory", h.handleInventory)
			r.Post("/activity", h.handleActivity)
			r.Get("/webfilter/dynamic", h.handleWebFilterDynamic)
			r.Get("/commands", h.handleCommands)
			r.Post("/commands/{id}/ack", h.handleCommandAck)
			r.Post("/commands/{id}/result", h.handleCommandResult)
			r.Post("/telemetry", h.handleTelemetry)
			r.Post("/renew", h.handleRenew)
			r.Post("/helpdesk/broadcasts/{id}/ack", h.handleHelpdeskBroadcastAck)
			r.Post("/helpdesk/im", h.handleTrayIMReply)
			r.Get("/remote/files/{id}/download", h.handleRemoteFileDownload)
			r.Post("/remote/files/{id}/upload", h.handleRemoteFileUpload)
			r.Post("/host-files/{id}/upload", h.handleHostFileUpload)
			r.Get("/host-files/{id}/download", h.handleHostFileDownload)
			r.Get("/update-check", h.handleUpdateCheck)
			r.Get("/package", h.handlePackageMeta)
			r.Get("/package/download", h.handlePackageDownload)
			r.Post("/remote/{id}/hello", h.handleRemoteHello)
			r.Post("/remote/{id}/frame", h.handleRemoteFrameUpload)
			r.Get("/remote/{id}/events", h.handleRemoteEvents)
			r.Get("/remote/{id}/ws", h.handleRemoteAgentWS)
			r.Post("/remote/{id}/bye", h.handleRemoteBye)
			r.Get("/relay", h.handleRelayPersistent)
			r.Get("/relay/session/{id}", h.handleRelaySessionWS)
			r.Get("/update/{id}/artifact", func(w http.ResponseWriter, r *http.Request) {
				writeErr(w, 404, "no_active_plan", "Brak aktywnego planu aktualizacji dla tego agenta (OTA — faza F5).")
			})
			r.Post("/update/{id}/result", func(w http.ResponseWriter, r *http.Request) {
				writeErr(w, 501, "not_implemented", "Raportowanie kroków OTA — faza F5.")
			})
		})
		r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeErr(w, 404, "not_found", "Nie znaleziono.") })
	})
}

// ---------- identity ----------

type agentCtx struct {
	ID, TenantID, Hostname, Status string
	CertNotAfter                   time.Time
	Fingerprint                    string
}

type ctxKey struct{}

func current(r *http.Request) *agentCtx { a, _ := r.Context().Value(ctxKey{}).(*agentCtx); return a }

func directPeer(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// clientFingerprint returns the verified client-certificate fingerprint, or "".
func (h *Handler) clientFingerprint(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return pki.Fingerprint(r.TLS.PeerCertificates[0].Raw)
	}
	if h.Trusted.Contains(directPeer(r)) {
		return pki.NormalizeFingerprint(r.Header.Get(HeaderFingerprint))
	}
	return ""
}

func (h *Handler) authAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		// Remote desktop streams run at frame rate and carry their own per-session token.
		if !strings.Contains(r.URL.Path, "/remote/") && !strings.Contains(r.URL.Path, "/relay") && !h.agentRL.Allow(ip) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, 429, "rate_limited", "Zbyt wiele żądań.")
			return
		}
		fp := h.clientFingerprint(r)
		if fp == "" {
			writeErr(w, 401, "client_cert_required", "Wymagany certyfikat klienta (mTLS).")
			return
		}
		a := &agentCtx{Fingerprint: fp}
		var certRevoked, agentRevokedAt *time.Time
		err := h.DB.QueryRow(r.Context(), `SELECT a.id::text, COALESCE(a.tenant_id::text,''), a.hostname, a.status::text, c.not_after, c.revoked_at, a.revoked_at
			FROM agent_certs c JOIN agents a ON a.id=c.agent_id WHERE c.fingerprint_sha256=$1`, fp).
			Scan(&a.ID, &a.TenantID, &a.Hostname, &a.Status, &a.CertNotAfter, &certRevoked, &agentRevokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			h.deny(r, "", "unknown_certificate")
			writeErr(w, 401, "unknown_certificate", "Nieznany certyfikat agenta.")
			return
		}
		if err != nil {
			internalErr(w, r, err)
			return
		}
		if a.Status == "revoked" || certRevoked != nil || agentRevokedAt != nil {
			h.deny(r, a.ID, "agent_revoked")
			writeErr(w, 403, "agent_revoked", "Agent został odwołany w panelu.")
			return
		}
		if !h.Now().Before(a.CertNotAfter) {
			writeErr(w, 401, "certificate_expired", "Certyfikat agenta wygasł — wymagana ponowna rejestracja.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, a)))
	})
}

func (h *Handler) deny(r *http.Request, agentID, reason string) {
	ip := clientIP(r)
	slog.Warn("agent request denied", "reason", reason, "agent", agentID, "ip", ip, "path", r.URL.Path)
	if !h.denyRL.Allow(reason + agentID + ip) {
		return
	}
	h.audit(audit.Entry{ActorType: "agent", ActorID: agentID, IP: ip, Action: "agent.auth_denied", ObjectType: "agent", ObjectID: agentID, Result: "denied", Details: map[string]any{"reason": reason, "path": trunc(r.URL.Path, 120)}})
}

func (h *Handler) audit(e audit.Entry) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := (&audit.Logger{DB: h.DB}).Record(ctx, e); err != nil {
		slog.Error("audit write failed", "action", e.Action, "err", err)
	}
}

// ---------- enroll ----------

var (
	reHostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-_]{0,252}$`)
	reVersion  = regexp.MustCompile(`^v?[0-9]{1,5}(\.[0-9]{1,5}){0,3}([-+][0-9A-Za-z.\-]{1,32})?$`)
	reGUID     = regexp.MustCompile(`^[0-9A-Za-z{}\-]{0,64}$`)
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type enrollReq struct {
	EnrollmentToken string `json:"enrollment_token"`
	LicenseKey      string `json:"license_key"`
	CSRPEM          string `json:"csr_pem"`
	Hostname        string `json:"hostname"`
	MachineGUID     string `json:"machine_guid"`
	OSVersion       string `json:"os_version"`
	AgentVersion    string `json:"agent_version"`
}

func cleanText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

// cleanWindowsAccount strips WTS ANSI→UTF-16LE mojibake (StraZ→瑓慲Z) and rejects leftover CJK SAM tokens.
func cleanWindowsAccount(s string, max int) string {
	s = cleanText(s, max)
	if s == "" {
		return ""
	}
	cjk := 0
	for _, r := range s {
		if r >= 0x3400 && r <= 0x9FFF {
			cjk++
		}
	}
	if cjk > 0 && cjk*2 >= len([]rune(s)) {
		if repaired := repairUTF8AsUTF16LE(s); repaired != "" {
			s = cleanText(repaired, max)
		} else {
			return ""
		}
	}
	for _, r := range s {
		if r >= 0x3400 && r <= 0x9FFF {
			return ""
		}
	}
	return s
}

func repairUTF8AsUTF16LE(s string) string {
	raw := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r > 0xFFFF {
			return ""
		}
		raw = append(raw, byte(r&0xff), byte(r>>8))
	}
	for len(raw) > 0 && raw[len(raw)-1] == 0 {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 || !utf8.Valid(raw) {
		return ""
	}
	out := strings.TrimSpace(string(raw))
	if out == "" {
		return ""
	}
	// WTS SAM/domain: letters, digits, and a few separators only.
	for _, r := range out {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' || r == '+' || r == '\\' || r == '@'
		if !ok {
			return ""
		}
	}
	return out
}

type apiErr struct {
	status    int
	code, msg string
}

func (e apiErr) Error() string { return e.code }

func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !h.enrollRL.Allow(ip) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, 429, "rate_limited", "Zbyt wiele prób rejestracji.")
		return
	}
	if h.CA == nil {
		writeErr(w, 503, "pki_not_configured", "CA agentów nie jest skonfigurowane na serwerze (ARNET_AGENT_CA_*).")
		return
	}
	var req enrollReq
	if !decode(w, r, &req, MaxJSONBody) {
		return
	}
	req.Hostname = strings.TrimSpace(req.Hostname)
	req.AgentVersion = strings.TrimSpace(req.AgentVersion)
	req.MachineGUID = strings.TrimSpace(req.MachineGUID)
	req.LicenseKey = auth.NormalizeLicenseKey(req.LicenseKey)
	req.EnrollmentToken = strings.TrimSpace(req.EnrollmentToken)
	useLicense := req.LicenseKey != ""
	useToken := strings.HasPrefix(req.EnrollmentToken, "arnet-enr-") && len(req.EnrollmentToken) <= 128
	switch {
	case !useLicense && !useToken:
		h.audit(audit.Entry{ActorType: "agent", IP: ip, Action: "agent.enroll", ObjectType: "agent", Result: "denied", Details: map[string]any{"reason": "missing_credential", "hostname": trunc(req.Hostname, 64)}})
		writeErr(w, 401, "invalid_credential", "Podaj license_key (AR-…) lub legacy enrollment_token.")
		return
	case useLicense && !auth.ValidLicenseKeyShape(req.LicenseKey):
		h.audit(audit.Entry{ActorType: "agent", IP: ip, Action: "agent.enroll", ObjectType: "agent", Result: "denied", Details: map[string]any{"reason": "malformed_license", "hostname": trunc(req.Hostname, 64)}})
		writeErr(w, 401, "invalid_license", "Klucz licencji produktu jest nieprawidłowy.")
		return
	case !reHostname.MatchString(req.Hostname):
		writeErr(w, 400, "bad_hostname", "Nieprawidłowa nazwa hosta.")
		return
	case req.AgentVersion != "" && !reVersion.MatchString(req.AgentVersion):
		writeErr(w, 400, "bad_version", "Nieprawidłowa wersja agenta.")
		return
	case !reGUID.MatchString(req.MachineGUID):
		writeErr(w, 400, "bad_machine_guid", "Nieprawidłowy MachineGuid.")
		return
	}
	csr, err := pki.ParseCSR([]byte(req.CSRPEM))
	if err != nil {
		writeErr(w, 400, "bad_csr", "Nieprawidłowy CSR (wymagany ECDSA P-256/P-384 lub RSA ≥ 2048, poprawny podpis).")
		return
	}
	osv := cleanText(req.OSVersion, 200)
	var agentID, tenantID string
	var licenseID *string
	var iss *pki.Issued
	var superseded []string
	err = pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		var tokID *string
		if useLicense {
			var licID, status string
			var seats int
			var support *time.Time
			err := tx.QueryRow(r.Context(), `
				SELECT id::text, tenant_id::text, agent_seats, status, support_until
				FROM tenant_licenses WHERE license_key_hash=$1 FOR UPDATE`,
				auth.HashToken(req.LicenseKey)).Scan(&licID, &tenantID, &seats, &status, &support)
			if errors.Is(err, pgx.ErrNoRows) {
				return apiErr{401, "invalid_license", "unknown"}
			}
			if err != nil {
				return err
			}
			if status != "active" {
				return apiErr{403, "license_inactive", status}
			}
			if support != nil && !h.Now().Before(support.Add(24*time.Hour)) {
				// support_until is a date; allow through end of that day — soft: still enroll if seats ok
			}
			licenseID = &licID
			// Seat check after supersede accounting: count active excluding same machine_guid.
			var used int
			err = tx.QueryRow(r.Context(), `
				SELECT COUNT(*)::int FROM agents
				WHERE tenant_id=$1::uuid AND status<>'revoked' AND enrolled_at IS NOT NULL
				  AND NOT ($2<>'' AND machine_guid=$2)`, tenantID, req.MachineGUID).Scan(&used)
			if err != nil {
				return err
			}
			if seats > 0 && used >= seats {
				return apiErr{403, "seats_exhausted", "limit"}
			}
		} else {
			var id string
			var exp time.Time
			var used, revoked *time.Time
			err := tx.QueryRow(r.Context(), `SELECT id::text, tenant_id::text, expires_at, used_at, revoked_at FROM enrollment_tokens WHERE token_hash=$1 FOR UPDATE`,
				auth.HashToken(req.EnrollmentToken)).Scan(&id, &tenantID, &exp, &used, &revoked)
			if errors.Is(err, pgx.ErrNoRows) {
				return apiErr{401, "invalid_token", "unknown"}
			}
			if err != nil {
				return err
			}
			switch {
			case used != nil:
				return apiErr{401, "invalid_token", "already_used"}
			case revoked != nil:
				return apiErr{401, "invalid_token", "revoked"}
			case !h.Now().Before(exp):
				return apiErr{401, "invalid_token", "expired"}
			}
			tokID = &id
		}
		// Re-install / OTA re-enroll on the same machine: reuse the existing agent row
		// (same machine_guid) so history, branch and commands stay attached. Extra
		// duplicate rows for the same GUID are retired as superseded stubs.
		// Fallback: inherit Oddział from a previous same-hostname row.
		var inheritBranch *string
		reused := false
		if req.MachineGUID != "" {
			var existingID string
			var existingBranch *string
			err := tx.QueryRow(r.Context(), `
				SELECT id::text, branch_id::text FROM agents
				WHERE tenant_id=$1::uuid AND machine_guid=$2 AND enrolled_at IS NOT NULL
				ORDER BY CASE WHEN status<>'revoked' THEN 0 ELSE 1 END, enrolled_at DESC NULLS LAST
				LIMIT 1`, tenantID, req.MachineGUID).Scan(&existingID, &existingBranch)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if existingID != "" {
				agentID = existingID
				reused = true
				if existingBranch != nil && *existingBranch != "" {
					v := *existingBranch
					inheritBranch = &v
				}
				rows, qerr := tx.Query(r.Context(), `
					UPDATE agents SET status='revoked', revoked_at=now(), revoke_reason='superseded by re-enrollment'
					WHERE tenant_id=$1::uuid AND machine_guid=$2 AND id<>$3::uuid AND status<>'revoked' AND enrolled_at IS NOT NULL
					RETURNING id::text`, tenantID, req.MachineGUID, agentID)
				if qerr != nil {
					return qerr
				}
				for rows.Next() {
					var id string
					if err := rows.Scan(&id); err != nil {
						rows.Close()
						return err
					}
					superseded = append(superseded, id)
				}
				err = rows.Err()
				rows.Close()
				if err != nil {
					return err
				}
			}
		}
		if inheritBranch == nil {
			var bid *string
			err := tx.QueryRow(r.Context(), `
				SELECT branch_id::text FROM agents
				WHERE tenant_id=$1::uuid AND lower(hostname)=lower($2) AND branch_id IS NOT NULL
				ORDER BY CASE WHEN status<>'revoked' THEN 0 ELSE 1 END, enrolled_at DESC NULLS LAST
				LIMIT 1`, tenantID, req.Hostname).Scan(&bid)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if bid != nil && *bid != "" {
				inheritBranch = bid
			}
		}
		if reused {
			if _, err := tx.Exec(r.Context(), `
				UPDATE agents SET hostname=$2, os_version=$3, agent_version=$4, status='active',
					revoked_at=NULL, revoke_reason=NULL, enrolled_at=COALESCE(enrolled_at, now()),
					last_ip=$5, branch_id=COALESCE($6::uuid, branch_id),
					enrollment_token_id=COALESCE($7::uuid, enrollment_token_id),
					license_id=COALESCE($8::uuid, license_id)
				WHERE id=$1::uuid`,
				agentID, req.Hostname, osv, req.AgentVersion, nullIP(ip), inheritBranch, tokID, licenseID); err != nil {
				return err
			}
		} else {
			if err := tx.QueryRow(r.Context(), `INSERT INTO agents (tenant_id, branch_id, hostname, machine_guid, os_version, agent_version, status, enrolled_at, last_ip, enrollment_token_id, license_id)
				VALUES ($1,$2::uuid,$3,$4,$5,$6,'active',now(),$7,$8::uuid,$9::uuid) RETURNING id::text`,
				tenantID, inheritBranch, req.Hostname, req.MachineGUID, osv, req.AgentVersion, nullIP(ip), tokID, licenseID).Scan(&agentID); err != nil {
				return err
			}
		}
		// Retire prior certs for this agent (and any extra GUID stubs) before issuing a fresh one.
		certTargets := append([]string{agentID}, superseded...)
		if _, err := tx.Exec(r.Context(), `UPDATE agent_certs SET revoked_at=now(), reason='superseded' WHERE agent_id = ANY($1::uuid[]) AND revoked_at IS NULL`, certTargets); err != nil {
			return err
		}
		if iss, err = h.CA.SignAgentCSR(csr, agentID, h.CertValidity); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO agent_certs (agent_id, serial, fingerprint_sha256, not_before, not_after, reason) VALUES ($1,$2,$3,$4,$5,'enroll')`,
			agentID, iss.Serial, iss.Fingerprint, iss.NotBefore, iss.NotAfter); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE agents SET cert_serial=$2, cert_fingerprint=$3, cert_not_after=$4 WHERE id=$1`, agentID, iss.Serial, iss.Fingerprint, iss.NotAfter); err != nil {
			return err
		}
		if tokID != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE enrollment_tokens SET used_at=now(), used_by_agent_id=$2 WHERE id=$1`, *tokID, agentID); err != nil {
				return err
			}
		}
		details := map[string]any{"hostname": req.Hostname, "tenant_id": tenantID, "cert_serial": iss.Serial, "cert_not_after": iss.NotAfter.Format(time.RFC3339), "agent_version": req.AgentVersion, "superseded": strings.Join(superseded, ","), "reused": reused}
		if inheritBranch != nil {
			details["branch_id"] = *inheritBranch
			details["branch_inherited"] = true
		}
		if licenseID != nil {
			details["license_id"] = *licenseID
			details["via"] = "license_key"
		}
		if tokID != nil {
			details["token_id"] = *tokID
			details["via"] = "enrollment_token"
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "agent", ActorID: agentID, IP: ip, Action: "agent.enroll", ObjectType: "agent", ObjectID: agentID, Result: "ok", Details: details})
	})
	var ae apiErr
	if errors.As(err, &ae) {
		h.audit(audit.Entry{ActorType: "agent", IP: ip, Action: "agent.enroll", ObjectType: "agent", Result: "denied", Details: map[string]any{"reason": ae.msg, "code": ae.code, "hostname": trunc(req.Hostname, 64)}})
		msg := "Token rejestracji jest nieprawidłowy, wygasł lub został już użyty."
		switch ae.code {
		case "invalid_license", "license_inactive":
			msg = "Klucz licencji jest nieprawidłowy lub nieaktywny."
		case "seats_exhausted":
			msg = "Wykorzystano limit stanowisk (agentów) dla tej licencji."
		}
		writeErr(w, ae.status, ae.code, msg)
		return
	}
	if err != nil {
		internalErr(w, r, err)
		return
	}
	slog.Info("agent enrolled", "agent", agentID, "hostname", req.Hostname, "ip", ip)
	writeJSON(w, 201, map[string]any{
		"agent_id":               agentID,
		"tenant_id":              tenantID,
		"cert_pem":               string(iss.CertPEM),
		"ca_chain_pem":           string(h.CA.CertPEM),
		"cert_serial":            iss.Serial,
		"cert_not_after":         iss.NotAfter,
		"server_sign_pubkey":     h.signPub(),
		"heartbeat_interval_sec": int(HeartbeatInterval / time.Second),
		"server_version":         h.Version,
	})
}

func (h *Handler) signPub() any {
	if h.CmdSigner == nil {
		return nil
	}
	return h.CmdSigner.PublicKeyB64()
}

// ---------- heartbeat ----------

func (h *Handler) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	var req struct {
		AgentVersion  string            `json:"agent_version"`
		UptimeSec     int64             `json:"uptime_sec"`
		ModulesStatus map[string]string `json:"modules_status"`
		Hostname      string            `json:"hostname"`
		OSVersion     string            `json:"os_version"`
		CpuPct        *float64          `json:"cpu_pct"`
		MemPct        *float64          `json:"mem_pct"`
		DiskPct       *float64          `json:"disk_pct"`
		NetBps        *float64          `json:"net_bps"`
		BehindNAT     *bool             `json:"behind_nat"`
		ActiveURL     string            `json:"active_url"`
		ActiveTitle   string            `json:"active_title"`
	}
	if !decode(w, r, &req, 64<<10) {
		return
	}
	clampPct := func(p *float64) any {
		if p == nil {
			return nil
		}
		v := *p
		if v < 0 {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		return v
	}
	clampNet := func(p *float64) any {
		if p == nil {
			return nil
		}
		v := *p
		if v < 0 {
			v = 0
		}
		return v
	}
	if req.AgentVersion != "" && !reVersion.MatchString(req.AgentVersion) {
		writeErr(w, 400, "bad_version", "Nieprawidłowa wersja agenta.")
		return
	}
	if req.Hostname != "" && !reHostname.MatchString(req.Hostname) {
		writeErr(w, 400, "bad_hostname", "Nieprawidłowa nazwa hosta.")
		return
	}
	mods := map[string]string{}
	for k, v := range req.ModulesStatus {
		if len(mods) >= 32 {
			break
		}
		mods[cleanText(k, 40)] = cleanText(v, 120)
	}
	if req.UptimeSec < 0 {
		req.UptimeSec = 0
	}
	if req.BehindNAT != nil {
		h.setAgentBehindNAT(a.ID, *req.BehindNAT)
	}
	ip := clientIP(r)
	var prevStatus, minVer string
	var pending int
	err := pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `SELECT status::text FROM agents WHERE id=$1 FOR UPDATE`, a.ID).Scan(&prevStatus); err != nil {
			return err
		}
		if prevStatus == "revoked" {
			return apiErr{403, "agent_revoked", "revoked"}
		}
		activeURL := cleanText(req.ActiveURL, 2000)
		activeTitle := cleanText(req.ActiveTitle, 500)
		if _, err := tx.Exec(r.Context(), `UPDATE agents SET last_heartbeat_at=now(), last_ip=$2, status='active',
			agent_version=COALESCE(NULLIF($3,''), agent_version), uptime_sec=$4, modules_status=$5,
			hostname=COALESCE(NULLIF($6,''), hostname), os_version=COALESCE(NULLIF($7,''), os_version),
			live_cpu_pct=COALESCE($8::real, live_cpu_pct),
			live_mem_pct=COALESCE($9::real, live_mem_pct),
			live_disk_pct=COALESCE($10::real, live_disk_pct),
			live_net_bps=COALESCE($11::real, live_net_bps),
			live_metrics_at=CASE WHEN $8::real IS NOT NULL OR $9::real IS NOT NULL OR $10::real IS NOT NULL OR $11::real IS NOT NULL THEN now() ELSE live_metrics_at END,
			active_url=CASE WHEN $12<>'' THEN $12 ELSE active_url END,
			active_title=CASE WHEN $13<>'' THEN $13 ELSE active_title END,
			active_tab_at=CASE WHEN $12<>'' OR $13<>'' THEN now() ELSE active_tab_at END
			WHERE id=$1`,
			a.ID, nullIP(ip), req.AgentVersion, req.UptimeSec, mods, req.Hostname, cleanText(req.OSVersion, 200),
			clampPct(req.CpuPct), clampPct(req.MemPct), clampPct(req.DiskPct), clampNet(req.NetBps), activeURL, activeTitle); err != nil {
			if strings.Contains(err.Error(), "active_url") || strings.Contains(err.Error(), "active_title") {
				if _, err = tx.Exec(r.Context(), `UPDATE agents SET last_heartbeat_at=now(), last_ip=$2, status='active',
					agent_version=COALESCE(NULLIF($3,''), agent_version), uptime_sec=$4, modules_status=$5,
					hostname=COALESCE(NULLIF($6,''), hostname), os_version=COALESCE(NULLIF($7,''), os_version),
					live_cpu_pct=COALESCE($8::real, live_cpu_pct),
					live_mem_pct=COALESCE($9::real, live_mem_pct),
					live_disk_pct=COALESCE($10::real, live_disk_pct),
					live_net_bps=COALESCE($11::real, live_net_bps),
					live_metrics_at=CASE WHEN $8::real IS NOT NULL OR $9::real IS NOT NULL OR $10::real IS NOT NULL OR $11::real IS NOT NULL THEN now() ELSE live_metrics_at END
					WHERE id=$1`,
					a.ID, nullIP(ip), req.AgentVersion, req.UptimeSec, mods, req.Hostname, cleanText(req.OSVersion, 200),
					clampPct(req.CpuPct), clampPct(req.MemPct), clampPct(req.DiskPct), clampNet(req.NetBps)); err != nil {
					return err
				}
			} else {
				return err
			}
		}
		if req.CpuPct != nil || req.MemPct != nil || req.DiskPct != nil || req.NetBps != nil {
			// Throttle history to ~1/min; prune older than 24h.
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO agent_live_metrics (agent_id, observed_at, cpu_pct, mem_pct, disk_pct, net_bps)
				SELECT $1::uuid, now(), $2::real, $3::real, $4::real, $5::real
				WHERE NOT EXISTS (
					SELECT 1 FROM agent_live_metrics
					WHERE agent_id=$1::uuid AND observed_at > now() - interval '50 seconds'
				)`,
				a.ID, clampPct(req.CpuPct), clampPct(req.MemPct), clampPct(req.DiskPct), clampNet(req.NetBps)); err != nil {
				// Table may be missing before migrate — ignore soft.
				if !strings.Contains(err.Error(), "agent_live_metrics") && !strings.Contains(err.Error(), "live_net_bps") && !strings.Contains(err.Error(), "net_bps") {
					return err
				}
			} else if _, err := tx.Exec(r.Context(), `
				DELETE FROM agent_live_metrics
				WHERE agent_id=$1::uuid AND observed_at < now() - interval '24 hours'`, a.ID); err != nil {
				return err
			}
		}
		if prevStatus == "offline" {
			if _, err := tx.Exec(r.Context(), `UPDATE alerts SET status='closed', closed_at=now() WHERE agent_id=$1 AND kind='agent_offline' AND status<>'closed'`, a.ID); err != nil {
				return err
			}
			if err := audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "agent", ActorID: a.ID, IP: ip, Action: "agent.online", ObjectType: "agent", ObjectID: a.ID, Result: "ok", Details: map[string]any{"hostname": a.Hostname}}); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM commands WHERE agent_id=$1 AND status='queued' AND expires_at>now() AND signature IS NOT NULL`, a.ID).Scan(&pending); err != nil {
			return err
		}
		return tx.QueryRow(r.Context(), `SELECT COALESCE((SELECT min_agent_version FROM tenant_agent_policy WHERE tenant_id=$1::uuid),'0.0.0')`, nullStr(a.TenantID)).Scan(&minVer)
	})
	var ae apiErr
	if errors.As(err, &ae) {
		writeErr(w, ae.status, ae.code, "Agent został odwołany w panelu.")
		return
	}
	if err != nil {
		internalErr(w, r, err)
		return
	}
	now := h.Now()
	updateAvail := false
	if pkg, _ := agentpkg.Latest(h.distDir()); pkg != nil && store.CompareVersions(req.AgentVersion, pkg.Version) < 0 {
		updateAvail = true
	}
	pub := h.signPub()
	if pubStr, ok := pub.(string); ok && pubStr != "" && pending > 0 {
		slog.Info("agent heartbeat with pending commands", "agent", a.ID, "hostname", a.Hostname, "pending", pending, "sign_pubkey_len", len(pubStr))
	}
	// LAN control-panel: snappy Pliki / RD — idle 2s, pending commands 1s (agent ≥ 0.13.8).
	hbSec := 2
	if pending > 0 {
		hbSec = 1
	}
	resp := map[string]any{
		"status":                 "active",
		"agent_id":               a.ID,
		"server_time":            now.UTC(),
		"server_version":         h.Version,
		"heartbeat_interval_sec": hbSec,
		"commands_pending":       pending,
		"renew_recommended":      a.CertNotAfter.Sub(now) < RenewBefore,
		"cert_not_after":         a.CertNotAfter,
		"update_available":       updateAvail,
		"min_agent_version":      minVer,
		"server_sign_pubkey":     pub,
	}
	pol := loadUSBPolicyForAgent(r.Context(), h.DB, a.ID, a.TenantID)
	pol = mergeTempUSBUnblocks(r.Context(), h.DB, a.ID, pol)
	if pol != nil {
		resp["usb_policy"] = pol
	}
	resp["activity_policy"] = loadActivityPolicyForAgent(r.Context(), h.DB, a.ID, a.TenantID)
	if n := h.promoteDeferredDeploys(r.Context(), a.ID); n > 0 {
		pending += n
		resp["commands_pending"] = pending
		resp["deferred_promoted"] = n
	}
	if h.RelayEnabled {
		resp["relay_recommended"] = true
		resp["relay_ws_path"] = "agent/v1/relay"
	}
	writeJSON(w, 200, resp)
}

// loadUSBPolicyForAgent returns the most specific enabled USB policy using Atlas hierarchy:
// host (agent_id) > network map > branch > tenant-wide.
func loadUSBPolicyForAgent(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, agentID, tenantID string) map[string]any {
	if tenantID == "" {
		return nil
	}
	var branchID, hostname, lastIP string
	_ = db.QueryRow(ctx, `
		SELECT COALESCE(branch_id::text,''), COALESCE(hostname,''), COALESCE(host(last_ip),'')
		FROM agents WHERE id=$1::uuid`, agentID).Scan(&branchID, &hostname, &lastIP)
	var id, name, mode, scope string
	var enabled, allowEnc, blockUnenc, exclPrint bool
	var allow, thumbs []byte
	err := db.QueryRow(ctx, `
		SELECT id::text, name, mode, enabled, allow_list,
		       COALESCE(allow_encrypted_removable,false), COALESCE(block_unencrypted,false),
		       COALESCE(exclude_printers,false),
		       COALESCE(encrypted_cert_thumbprints,'[]'::jsonb),
		       CASE
		         WHEN agent_id = $2::uuid THEN 'host'
		         WHEN network_map_id IS NOT NULL THEN 'map'
		         WHEN branch_id IS NOT NULL THEN 'branch'
		         ELSE 'tenant'
		       END AS scope_kind
		FROM usb_policies
		WHERE tenant_id=$1::uuid AND enabled
		  AND (
		    agent_id = $2::uuid
		    OR (
		      network_map_id IS NOT NULL
		      AND EXISTS (
		        SELECT 1 FROM network_map_members mm
		        JOIN network_devices d ON d.id = mm.device_id
		        WHERE mm.map_id = usb_policies.network_map_id
		          AND (
		            ($3 <> '' AND lower(COALESCE(d.hostname,'')) = lower($3))
		            OR ($4 <> '' AND host(d.ip) = $4)
		          )
		      )
		    )
		    OR (agent_id IS NULL AND network_map_id IS NULL AND (branch_id IS NULL OR branch_id = NULLIF($5,'')::uuid))
		  )
		ORDER BY CASE
		  WHEN agent_id = $2::uuid THEN 0
		  WHEN network_map_id IS NOT NULL THEN 1
		  WHEN branch_id IS NOT NULL THEN 2
		  ELSE 3
		END
		LIMIT 1`, tenantID, agentID, hostname, lastIP, branchID).
		Scan(&id, &name, &mode, &enabled, &allow, &allowEnc, &blockUnenc, &exclPrint, &thumbs, &scope)
	if err != nil {
		return nil
	}
	var allowList any = []any{}
	_ = json.Unmarshal(allow, &allowList)
	var thumbList any = []any{}
	_ = json.Unmarshal(thumbs, &thumbList)
	return map[string]any{
		"id": id, "name": name, "mode": mode, "enabled": enabled, "allow_list": allowList,
		"allow_encrypted_removable": allowEnc, "block_unencrypted": blockUnenc, "exclude_printers": exclPrint,
		"encrypted_cert_thumbprints": thumbList,
		"scope":                      scope,
	}
}

// ---------- inventory ----------

func (h *Handler) handleInventory(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	var req struct {
		CollectedAt *time.Time     `json:"collected_at"`
		Data        map[string]any `json:"data"`
	}
	if !decode(w, r, &req, MaxJSONBody) {
		return
	}
	if len(req.Data) == 0 {
		writeErr(w, 400, "empty_inventory", "Brak danych inwentaryzacji.")
		return
	}
	if err := h.storeInventory(r.Context(), a, req.CollectedAt, req.Data); err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (h *Handler) storeInventory(ctx context.Context, a *agentCtx, at *time.Time, data map[string]any) error {
	t := h.Now()
	if at != nil && at.Before(t.Add(5*time.Minute)) && at.After(t.Add(-7*24*time.Hour)) {
		t = *at
	}
	str := func(k string, max int) string {
		if v, ok := data[k].(string); ok {
			return cleanText(v, max)
		}
		return ""
	}
	host := str("hostname", 253)
	if !reHostname.MatchString(host) {
		host = ""
	}
	ver := str("agent_version", 40)
	if !reVersion.MatchString(ver) {
		ver = ""
	}
	guid := str("machine_guid", 64)
	if !reGUID.MatchString(guid) {
		guid = ""
	}
	return pgx.BeginFunc(ctx, h.DB, func(tx pgx.Tx) error {
		var prev map[string]any
		_ = tx.QueryRow(ctx, `SELECT data FROM agent_inventory WHERE agent_id=$1 ORDER BY collected_at DESC LIMIT 1`, a.ID).Scan(&prev)
		if _, err := tx.Exec(ctx, `INSERT INTO agent_inventory (agent_id, collected_at, data) VALUES ($1,$2,$3)`, a.ID, t, data); err != nil {
			return err
		}
		if err := recordInventoryDiff(ctx, tx, a.ID, a.TenantID, prev, data); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE agents SET hostname=COALESCE(NULLIF($2,''),hostname), os_version=COALESCE(NULLIF($3,''),os_version),
			agent_version=COALESCE(NULLIF($4,''),agent_version), machine_guid=COALESCE(NULLIF($5,''),machine_guid) WHERE id=$1`,
			a.ID, host, str("os_version", 200), ver, guid); err != nil {
			return err
		}
		// Store startup items if provided by agent >= 0.12.0.
		if startupItems, ok := data["startup_items"]; ok && startupItems != nil {
			startupJSON, _ := json.Marshal(startupItems)
			if startupJSON != nil && string(startupJSON) != "null" {
				// Delete existing snapshot and re-insert.
				_, _ = tx.Exec(ctx, `DELETE FROM inventory_startup_items WHERE agent_id=$1`, a.ID)
				var items []map[string]any
				_ = json.Unmarshal(startupJSON, &items)
				for _, item := range items {
					kind, _ := item["kind"].(string)
					name, _ := item["name"].(string)
					cmd, _ := item["command"].(string)
					location, _ := item["location"].(string)
					userCtx, _ := item["user_context"].(string)
					enabled, _ := item["enabled"].(bool)
					_, _ = tx.Exec(ctx, `
						INSERT INTO inventory_startup_items (agent_id, tenant_id, kind, name, command, location, user_context, enabled)
						VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
						a.ID, a.TenantID, kind, name, cmd, location, userCtx, enabled)
				}
			}
		}
		// Store file_scan results if provided.
		if fileScanResults, ok := data["file_scan_results"]; ok && fileScanResults != nil {
			fsJSON, _ := json.Marshal(fileScanResults)
			if fsJSON != nil && string(fsJSON) != "null" {
				var results []map[string]any
				_ = json.Unmarshal(fsJSON, &results)
				_, _ = tx.Exec(ctx, `DELETE FROM file_scan_results WHERE agent_id=$1`, a.ID)
				for _, res := range results {
					path, _ := res["path"].(string)
					kind, _ := res["kind"].(string)
					if kind == "" {
						kind = "file"
					}
					sizeBytes := int64(0)
					switch sv := res["size_bytes"].(type) {
					case float64:
						sizeBytes = int64(sv)
					case int64:
						sizeBytes = sv
					case int:
						sizeBytes = int64(sv)
					}
					_, _ = tx.Exec(ctx, `
						INSERT INTO file_scan_results (agent_id, tenant_id, path, kind, size_bytes)
						VALUES ($1, $2, $3, $4, $5)`,
						a.ID, a.TenantID, path, kind, sizeBytes)
				}
			}
		}
		// keep the 20 most recent snapshots per agent
		_, err := tx.Exec(ctx, `DELETE FROM agent_inventory WHERE agent_id=$1 AND id NOT IN (SELECT id FROM agent_inventory WHERE agent_id=$1 ORDER BY collected_at DESC LIMIT 20)`, a.ID)
		return err
	})
}

// ---------- commands ----------

func (h *Handler) handleCommands(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	type cmd struct {
		ID        string          `json:"id"`
		Type      string          `json:"type"`
		Payload   json.RawMessage `json:"payload"`
		Nonce     string          `json:"nonce"`
		NotBefore time.Time       `json:"not_before"`
		ExpiresAt time.Time       `json:"expires_at"`
		Signature *string         `json:"signature"`
	}
	var list []cmd
	err := pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE commands SET status='expired', finished_at=now() WHERE agent_id=$1 AND status IN ('queued','delivered') AND expires_at<=now()`, a.ID); err != nil {
			return err
		}
		var version string
		if err := tx.QueryRow(r.Context(), `SELECT COALESCE(agent_version,'') FROM agents WHERE id=$1`, a.ID).Scan(&version); err != nil {
			return err
		}
		if !agentpkg.SupportsSignedUpdates(version) {
			if _, err := tx.Exec(r.Context(), `UPDATE commands SET status='cancelled', finished_at=now()
				WHERE agent_id=$1 AND type='self_update' AND status='queued'`, a.ID); err != nil {
				return err
			}
		}
		rows, err := tx.Query(r.Context(), `UPDATE commands SET status='delivered', delivered_at=now()
			WHERE id IN (SELECT id FROM commands WHERE agent_id=$1 AND status='queued' AND signature IS NOT NULL AND not_before<=now() AND expires_at>now() ORDER BY created_at LIMIT 20 FOR UPDATE SKIP LOCKED)
			RETURNING id::text, type, payload, nonce, not_before, expires_at, signature`, a.ID)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (cmd, error) {
			var c cmd
			var sig []byte
			err := row.Scan(&c.ID, &c.Type, &c.Payload, &c.Nonce, &c.NotBefore, &c.ExpiresAt, &sig)
			if len(sig) > 0 {
				s := base64.StdEncoding.EncodeToString(sig)
				c.Signature = &s
			}
			return c, err
		})
		return err
	})
	if err != nil {
		internalErr(w, r, err)
		return
	}
	if list == nil {
		list = []cmd{}
	}
	// Include signing pubkey so agents can refresh trust without waiting for a separate heartbeat field apply.
	writeJSON(w, 200, map[string]any{"commands": list, "poll_interval_sec": 60, "server_sign_pubkey": h.signPub()})
}

func (h *Handler) handleCommandAck(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono komendy.")
		return
	}
	tag, err := h.DB.Exec(r.Context(), `UPDATE commands SET status='running' WHERE id=$1 AND agent_id=$2 AND status='delivered'`, id, a.ID)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 409, "bad_state", "Komenda nie oczekuje na potwierdzenie.")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (h *Handler) handleCommandResult(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono komendy.")
		return
	}
	var req struct {
		Status   string         `json:"status"`
		ExitCode int            `json:"exit_code"`
		LogTail  string         `json:"log_tail"`
		Details  map[string]any `json:"details"`
	}
	if !decode(w, r, &req, MaxJSONBody) {
		return
	}
	if req.Status != "succeeded" && req.Status != "failed" {
		writeErr(w, 400, "bad_status", "Status musi być succeeded lub failed.")
		return
	}
	res := map[string]any{"exit_code": req.ExitCode, "log_tail": cleanTextKeepNL(req.LogTail, 8000), "details": req.Details}
	var typ string
	var payload json.RawMessage
	err := pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `UPDATE commands SET status=$3, finished_at=now(), result=$4 WHERE id=$1 AND agent_id=$2 AND status IN ('delivered','running')
			RETURNING type, payload`,
			id, a.ID, req.Status, res).Scan(&typ, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return apiErr{409, "bad_state", ""}
		}
		if err != nil {
			return err
		}
		if req.Status == "succeeded" {
			switch typ {
			case "network_probe":
				if err := applyNetworkProbeResult(r.Context(), tx, a.ID, payload, req.Details); err != nil {
					return err
				}
			case "network_check_run":
				raw, _ := req.Details["results"].([]any)
				var results []map[string]any
				for _, item := range raw {
					if m, ok := item.(map[string]any); ok {
						results = append(results, m)
					}
				}
				if err := applyNetworkCheckResultsTx(r.Context(), tx, results); err != nil {
					return err
				}
			case "snmp_poll_interfaces":
				if err := applySnmpInterfaceResult(r.Context(), tx, payload, req.Details); err != nil {
					slog.Warn("snmp_poll_interfaces result apply", "err", err)
				}
			case "wu_scan":
				if err := applyWuScanResult(r.Context(), tx, a.ID, req.Details); err != nil {
					return err
				}
			case "wu_install":
				if err := applyWuInstallResult(r.Context(), tx, a.ID, payload, req.Details); err != nil {
					return err
				}
			case "hd_message":
				if err := applyHDBroadcastDelivery(r.Context(), tx, a.ID, payload); err != nil {
					slog.Warn("hd_message delivery record", "agent", a.ID, "err", err)
				}
			case "collect_gpresult":
				if err := applyGpResultSnapshot(r.Context(), tx, a.ID, id, req.Details); err != nil {
					slog.Warn("collect_gpresult persist", "agent", a.ID, "err", err)
				}
			case "file_scan":
				if err := applyFileScanResult(r.Context(), tx, a.ID, a.TenantID, id, req.Details); err != nil {
					slog.Warn("file_scan persist", "agent", a.ID, "err", err)
				}
			case "collect_exe_registry":
				if err := applyExeRegistryResult(r.Context(), tx, a.ID, a.TenantID, req.Details); err != nil {
					slog.Warn("collect_exe_registry persist", "agent", a.ID, "err", err)
				}
			case "collect_winget":
				if err := applyWingetInventoryResult(r.Context(), tx, a.ID, a.TenantID, req.Details); err != nil {
					slog.Warn("collect_winget persist", "agent", a.ID, "err", err)
				}
			case "nakivo_sync":
				if err := applyNakivoSyncResult(r.Context(), tx, a.ID, payload, req.Details); err != nil {
					slog.Warn("nakivo_sync persist", "agent", a.ID, "err", err)
					return err
				}
			}
		} else if req.Status == "failed" && typ == "nakivo_sync" {
			_ = markNakivoSyncFailed(r.Context(), tx, payload, cleanText(req.LogTail, 500))
		} else if req.Status == "failed" && (typ == "wu_install" || typ == "wu_scan") {
			_, _ = tx.Exec(r.Context(), `INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, details)
				SELECT NULLIF($2,'')::uuid, $1::uuid, 'wu_failed', 'warning',
					'WU nieudane: ' || $3, jsonb_build_object('command_id',$4,'type',$5,'exit_code',$6,'log', $7)
				WHERE NOT EXISTS (
					SELECT 1 FROM alerts WHERE agent_id=$1::uuid AND kind='wu_failed' AND status<>'closed'
					  AND created_at > now() - interval '2 hours'
				)`, a.ID, a.TenantID, a.Hostname, id, typ, req.ExitCode, cleanText(req.LogTail, 300))
		}
		if typ == "self_update" {
			_, _ = tx.Exec(r.Context(), `UPDATE agent_rollout_results SET status=$3, log_tail=$4, updated_at=now()
				WHERE command_id=$1::uuid AND agent_id=$2::uuid`, id, a.ID, map[bool]string{true: "succeeded", false: "failed"}[req.Status == "succeeded"], cleanText(req.LogTail, 500))
		}
		if typ == "remote_desktop" && req.Status == "failed" {
			// Surface agent-side failures (e.g. signature_rejected) on the session so the UI is not stuck on "waiting".
			_, _ = tx.Exec(r.Context(), `UPDATE remote_sessions SET status='failed', ended_at=now(), error=$2
				WHERE command_id=$1::uuid AND status IN ('pending','active')`, id, cleanText(req.LogTail, 500))
		}
		if typ == "set_local_password" || typ == "nakivo_sync" {
			if typ == "set_local_password" {
				var account string
				var pl map[string]any
				_ = json.Unmarshal(payload, &pl)
				if pl != nil {
					if v, ok := pl["account"].(string); ok {
						account = v
					} else if v, ok := pl["username"].(string); ok {
						account = v
					}
				}
				if account != "" {
					st := map[bool]string{true: "succeeded", false: "failed"}[req.Status == "succeeded"]
					_, _ = tx.Exec(r.Context(), `UPDATE host_credentials SET last_pushed_at=now(), last_push_status=$3
						WHERE agent_id=$1::uuid AND account=lower($2)`, a.ID, account, st)
				}
			}
			// Never keep plaintext passwords in the commands table after the agent acknowledges the result.
			_, _ = tx.Exec(r.Context(), `UPDATE commands SET payload = payload - 'password' WHERE id=$1::uuid`, id)
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "agent", ActorID: a.ID, IP: clientIP(r), Action: "command.result", ObjectType: "command", ObjectID: id, Result: map[bool]string{true: "ok", false: "error"}[req.Status == "succeeded"],
			Details: map[string]any{"type": typ, "status": req.Status, "exit_code": req.ExitCode}})
	})
	var ae apiErr
	if errors.As(err, &ae) {
		writeErr(w, 409, "bad_state", "Komenda nie jest w trakcie wykonywania.")
		return
	}
	if err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func cleanTextKeepNL(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = s[len(s)-max:]
	}
	return s
}

func applyNakivoSyncResult(ctx context.Context, tx pgx.Tx, agentID string, payload json.RawMessage, details map[string]any) error {
	var meta struct {
		TenantID string `json:"tenant_id"`
	}
	_ = json.Unmarshal(payload, &meta)
	tid := strings.TrimSpace(meta.TenantID)
	if tid == "" {
		if details != nil {
			if v, ok := details["tenant_id"].(string); ok {
				tid = strings.TrimSpace(v)
			}
		}
	}
	if tid == "" {
		_ = tx.QueryRow(ctx, `SELECT tenant_id::text FROM nakivo_connections WHERE probe_agent_id=$1::uuid LIMIT 1`, agentID).Scan(&tid)
	}
	if tid == "" {
		return fmt.Errorf("nakivo_sync: missing tenant_id")
	}
	rawJobs, _ := details["jobs"].([]any)
	var connID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM nakivo_connections WHERE tenant_id=$1::uuid`, tid).Scan(&connID); err != nil {
		return err
	}
	for _, item := range rawJobs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		extID := stringifyAny(m["id"])
		if extID == "" {
			continue
		}
		name := stringifyAny(m["name"])
		typ := stringifyAny(m["type"])
		status := stringifyAny(m["last_status"])
		lastRun := parseOptionalTime(m["last_run_at"])
		lastOK := parseOptionalTime(m["last_success_at"])
		if _, err := tx.Exec(ctx, `
			INSERT INTO backup_jobs (connection_id, tenant_id, external_id, name, type, last_run_at, last_success_at, last_status)
			VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (connection_id, external_id) WHERE connection_id IS NOT NULL DO UPDATE SET
				name=EXCLUDED.name, type=EXCLUDED.type, last_run_at=EXCLUDED.last_run_at,
				last_success_at=EXCLUDED.last_success_at, last_status=EXCLUDED.last_status,
				tenant_id=EXCLUDED.tenant_id`,
			connID, tid, extID, name, typ, lastRun, lastOK, status); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE nakivo_connections SET last_error='', last_poll_at=now(), probe_agent_id=COALESCE(probe_agent_id,$2::uuid) WHERE id=$1::uuid`, connID, agentID)
	return err
}

func markNakivoSyncFailed(ctx context.Context, tx pgx.Tx, payload json.RawMessage, logTail string) error {
	var meta struct {
		TenantID string `json:"tenant_id"`
	}
	_ = json.Unmarshal(payload, &meta)
	tid := strings.TrimSpace(meta.TenantID)
	if tid == "" {
		return nil
	}
	msg := strings.TrimSpace(logTail)
	if msg == "" {
		msg = "nakivo_sync failed"
	}
	_, err := tx.Exec(ctx, `UPDATE nakivo_connections SET last_error=$1, last_poll_at=now() WHERE tenant_id=$2::uuid`, msg, tid)
	return err
}

func stringifyAny(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return x.String()
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func parseOptionalTime(v any) *time.Time {
	s := stringifyAny(v)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// ApplyNetworkProbeResult persists probe results (from an agent or the panel host itself).
func ApplyNetworkProbeResult(ctx context.Context, tx pgx.Tx, agentID string, payload json.RawMessage, details map[string]any) error {
	return applyNetworkProbeResult(ctx, tx, agentID, payload, details)
}

func applyNetworkProbeResult(ctx context.Context, tx pgx.Tx, agentID string, payload json.RawMessage, details map[string]any) error {
	var siteID string
	var meta struct {
		SiteID string `json:"site_id"`
	}
	_ = json.Unmarshal(payload, &meta)
	siteID = meta.SiteID
	if siteID == "" {
		_ = tx.QueryRow(ctx, `SELECT id::text FROM network_sites WHERE probe_agent_id=$1::uuid LIMIT 1`, agentID).Scan(&siteID)
	}
	if siteID == "" {
		return nil
	}
	raw, _ := details["results"].([]any)
	// Collapse multiple checks per host — any success means the host is up.
	type hostAgg struct {
		ok       bool
		best     map[string]any
		hostname string
		sysdescr string
	}
	byHost := map[string]*hostAgg{}
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		host, _ := m["host"].(string)
		if host == "" {
			continue
		}
		okProbe, _ := m["ok"].(bool)
		agg := byHost[host]
		if agg == nil {
			agg = &hostAgg{best: m}
			byHost[host] = agg
		}
		if okProbe {
			agg.ok = true
			agg.best = m
		} else if !agg.ok && agg.best == nil {
			agg.best = m
		}
		if hn, _ := m["hostname"].(string); hn != "" {
			hn = strings.TrimSpace(strings.TrimSuffix(hn, "."))
			if hn != "" && !strings.EqualFold(hn, host) && net.ParseIP(hn) == nil {
				agg.hostname = hn
			}
		}
		if sys, _ := m["sysdescr"].(string); strings.TrimSpace(sys) != "" {
			agg.sysdescr = strings.TrimSpace(sys)
		}
	}
	for host, agg := range byHost {
		m := agg.best
		if m == nil {
			continue
		}
		okProbe := agg.ok
		msg, _ := m["message"].(string)
		sys := agg.sysdescr
		if sys == "" {
			sys, _ = m["sysdescr"].(string)
		}
		kind, _ := m["kind"].(string)
		resolvedHost := agg.hostname
		if resolvedHost == "" {
			if hn, _ := m["hostname"].(string); hn != "" {
				hn = strings.TrimSpace(strings.TrimSuffix(hn, "."))
				if hn != "" && !strings.EqualFold(hn, host) && net.ParseIP(hn) == nil {
					resolvedHost = hn
				}
			}
		}
		var deviceID string
		if okProbe {
			if err := tx.QueryRow(ctx, `
				INSERT INTO network_devices (site_id, ip, hostname, status, last_seen_at, snmp_sysdescr)
				VALUES ($1::uuid, $2::inet, $3, 'up', now(), $4)
				ON CONFLICT (site_id, ip) DO UPDATE SET
					status='up',
					last_seen_at=now(),
					hostname=CASE
						WHEN EXCLUDED.hostname='' THEN network_devices.hostname
						WHEN EXCLUDED.hostname = host(EXCLUDED.ip)::text THEN network_devices.hostname
						ELSE EXCLUDED.hostname
					END,
					snmp_sysdescr=CASE WHEN EXCLUDED.snmp_sysdescr='' THEN network_devices.snmp_sysdescr ELSE EXCLUDED.snmp_sysdescr END
				RETURNING id::text`, siteID, host, resolvedHost, sys).Scan(&deviceID); err != nil {
				return err
			}
			_, _ = tx.Exec(ctx, `UPDATE network_alerts SET status='closed', closed_at=now()
				WHERE site_id=$1::uuid AND device_id=$2::uuid AND status='open' AND title LIKE $3`,
				siteID, deviceID, "Host niedostępny: "+host+"%")
		} else {
			// Do not invent devices for silent IPs during CIDR sweeps — only update known ones.
			err := tx.QueryRow(ctx, `
				UPDATE network_devices SET status='down', last_seen_at=now()
				WHERE site_id=$1::uuid AND ip=$2::inet
				RETURNING id::text`, siteID, host).Scan(&deviceID)
			if err != nil {
				continue
			}
			_, _ = tx.Exec(ctx, `
				INSERT INTO network_alerts (site_id, device_id, severity, title, details)
				SELECT $1::uuid, $2::uuid, 'warning', $3, $4::jsonb
				WHERE NOT EXISTS (
					SELECT 1 FROM network_alerts WHERE site_id=$1::uuid AND device_id=$2::uuid AND status='open' AND title=$3
				)`, siteID, deviceID, "Host niedostępny: "+host+" ("+kind+")", m)
		}
		if deviceID == "" {
			continue
		}
		if kind == "icmp" || kind == "tcp_port" || kind == "snmp" || kind == "snmp_oid" {
			var checkID string
			_ = tx.QueryRow(ctx, `SELECT id::text FROM network_checks WHERE device_id=$1::uuid AND kind=$2 LIMIT 1`, deviceID, kind).Scan(&checkID)
			if checkID == "" {
				_ = tx.QueryRow(ctx, `INSERT INTO network_checks (device_id, kind, params) VALUES ($1::uuid,$2,$3::jsonb) RETURNING id::text`,
					deviceID, kind, map[string]any{"port": m["port"], "community": m["community"]}).Scan(&checkID)
			}
			if checkID != "" {
				var lat any
				if v, ok := m["latency_ms"].(float64); ok {
					lat = v
				}
				if _, err := tx.Exec(ctx, `INSERT INTO network_check_results (check_id, ok, latency_ms, message, details)
					VALUES ($1::uuid,$2,$3,$4,$5::jsonb)`, checkID, okProbe, lat, cleanText(msg, 500), m); err != nil {
					return err
				}
			}
		}
	}
	_, _ = tx.Exec(ctx, `UPDATE network_sites SET last_probe_at=now() WHERE id=$1::uuid`, siteID)
	return nil
}

func applyWuScanResult(ctx context.Context, tx pgx.Tx, agentID string, details map[string]any) error {
	// Full replace of missing patches for this agent (same model as telemetry patches).
	if _, err := tx.Exec(ctx, `DELETE FROM patch_status WHERE agent_id=$1::uuid AND NOT installed`, agentID); err != nil {
		return err
	}
	updates, _ := details["updates"].([]any)
	for _, item := range updates {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		kb, _ := m["kb"].(string)
		title, _ := m["title"].(string)
		sev, _ := m["severity"].(string)
		reboot, _ := m["reboot_required"].(bool)
		if kb == "" && title == "" {
			continue
		}
		if kb == "" {
			kb = cleanText(title, 40)
		}
		kb = cleanText(kb, 40)
		classif, _ := m["classification"].(string)
		if classif == "" {
			classif = "Update"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO patch_status (agent_id, kb, title, classification, severity, installed, reboot_required)
			VALUES ($1::uuid,$2,$3,$4,$5,false,$6)`, agentID, kb, cleanText(title, 300), cleanText(classif, 80), cleanText(sev, 40), reboot); err != nil {
			return err
		}
	}
	return nil
}

func applyWuInstallResult(ctx context.Context, tx pgx.Tx, agentID string, payload json.RawMessage, details map[string]any) error {
	mark := func(kb string) error {
		kb = cleanText(kb, 40)
		if kb == "" {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE patch_status SET installed=true, detected_at=now() WHERE agent_id=$1::uuid AND kb=$2`, agentID, kb)
		return err
	}
	// Prefer explicit KB list from agent ≥ 0.5.26 (even when empty = nothing installed).
	if details != nil {
		if raw, ok := details["installed_kbs"].([]any); ok {
			for _, item := range raw {
				if s, ok := item.(string); ok {
					if err := mark(s); err != nil {
						return err
					}
				}
			}
			return nil
		}
	}
	var pl struct {
		KBFilter string `json:"kb_filter"`
	}
	_ = json.Unmarshal(payload, &pl)
	filter := strings.TrimSpace(pl.KBFilter)
	if filter != "" {
		_, err := tx.Exec(ctx, `UPDATE patch_status SET installed=true, detected_at=now()
			WHERE agent_id=$1::uuid AND NOT installed AND (kb ILIKE $2 OR title ILIKE $2)`,
			agentID, "%"+filter+"%")
		return err
	}
	if details != nil {
		if n, ok := details["installed"].(float64); ok && n > 0 {
			// Legacy agents without installed_kbs: mark all pending after a successful bulk install.
			_, err := tx.Exec(ctx, `UPDATE patch_status SET installed=true, detected_at=now() WHERE agent_id=$1::uuid AND NOT installed`, agentID)
			return err
		}
	}
	return nil
}

// ---------- telemetry (basic F2 ingest; rules/alerts = F3) ----------

type secEvent struct {
	EventID     int            `json:"event_id"`
	TimeCreated time.Time      `json:"time_created"`
	Account     string         `json:"account"`
	SourceIP    string         `json:"source_ip"`
	LogonType   *int           `json:"logon_type"`
	Severity    string         `json:"severity"`
	Raw         map[string]any `json:"raw"`
}

type sysError struct {
	LogName     string    `json:"log_name"`
	Provider    string    `json:"provider"`
	EventID     int       `json:"event_id"`
	Level       string    `json:"level"`
	Message     string    `json:"message"`
	TimeCreated time.Time `json:"time_created"`
}

type patch struct {
	KB             string `json:"kb"`
	Title          string `json:"title"`
	Classification string `json:"classification"`
	Severity       string `json:"severity"`
	Installed      bool   `json:"installed"`
	RebootRequired bool   `json:"reboot_required"`
}

var reBatch = regexp.MustCompile(`^[A-Za-z0-9._:\-]{8,80}$`)
var reKB = regexp.MustCompile(`^KB[0-9]{5,9}$`)
var severities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}

func (h *Handler) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	body := http.MaxBytesReader(w, r.Body, MaxTelemetryBody)
	var rd io.Reader = body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			writeErr(w, 400, "bad_gzip", "Nieprawidłowe dane gzip.")
			return
		}
		defer gz.Close()
		rd = io.LimitReader(gz, MaxTelemetryBody+1)
	}
	var req struct {
		BatchID        string         `json:"batch_id"`
		Inventory      map[string]any `json:"inventory"`
		SecurityEvents []secEvent     `json:"security_events"`
		SystemErrors   []sysError     `json:"system_errors"`
		Patches        *[]patch       `json:"patches"`
	}
	dec := json.NewDecoder(rd)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, 413, "body_too_large", "Zbyt duża paczka telemetrii.")
			return
		}
		writeErr(w, 400, "bad_request", "Nieprawidłowe dane telemetrii.")
		return
	}
	if !reBatch.MatchString(req.BatchID) {
		writeErr(w, 400, "bad_batch_id", "Wymagany batch_id (8–80 znaków [A-Za-z0-9._:-]).")
		return
	}
	if len(req.SecurityEvents) > maxEventsPerBatch || len(req.SystemErrors) > maxEventsPerBatch || (req.Patches != nil && len(*req.Patches) > 2000) {
		writeErr(w, 413, "batch_too_large", "Zbyt wiele rekordów w paczce.")
		return
	}
	now := h.Now()
	counts := map[string]int{"security_events": 0, "system_errors": 0, "patches": 0, "skipped": 0}
	duplicate := false
	err := pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `INSERT INTO telemetry_batches (agent_id, batch_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, a.ID, req.BatchID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			duplicate = true
			return nil
		}
		b := &pgx.Batch{}
		for _, e := range req.SecurityEvents {
			if e.EventID <= 0 || e.EventID > 65535 || e.TimeCreated.IsZero() || e.TimeCreated.After(now.Add(10*time.Minute)) {
				counts["skipped"]++
				continue
			}
			sev := strings.ToLower(e.Severity)
			if !severities[sev] {
				sev = "info"
			}
			var src any
			if ip, err := netip.ParseAddr(strings.TrimSpace(e.SourceIP)); err == nil {
				src = ip.String()
			}
			raw := e.Raw
			if raw == nil {
				raw = map[string]any{}
			}
			b.Queue(`INSERT INTO security_events (agent_id, event_id, time_created, account, source_ip, logon_type, raw, severity) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				a.ID, e.EventID, e.TimeCreated, cleanText(e.Account, 256), src, e.LogonType, raw, sev)
			counts["security_events"]++
		}
		for _, e := range req.SystemErrors {
			if e.TimeCreated.IsZero() {
				counts["skipped"]++
				continue
			}
			b.Queue(`INSERT INTO system_errors (agent_id, log_name, provider, event_id, level, message, time_created) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				a.ID, cleanText(e.LogName, 64), cleanText(e.Provider, 128), e.EventID, cleanText(e.Level, 16), cleanTextKeepNL(e.Message, 4000), e.TimeCreated)
			counts["system_errors"]++
		}
		if req.Patches != nil { // full snapshot semantics: replaces the agent's patch list
			b.Queue(`DELETE FROM patch_status WHERE agent_id=$1`, a.ID)
			for _, p := range *req.Patches {
				kb := strings.ToUpper(strings.TrimSpace(p.KB))
				if !reKB.MatchString(kb) {
					counts["skipped"]++
					continue
				}
				b.Queue(`INSERT INTO patch_status (agent_id, kb, title, classification, severity, installed, reboot_required) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
					a.ID, kb, cleanText(p.Title, 300), cleanText(p.Classification, 64), cleanText(p.Severity, 32), p.Installed, p.RebootRequired)
				counts["patches"]++
			}
		}
		if b.Len() > 0 {
			if err := tx.SendBatch(r.Context(), b).Close(); err != nil {
				return err
			}
		}
		_, err = tx.Exec(r.Context(), `UPDATE telemetry_batches SET counts=$3 WHERE agent_id=$1 AND batch_id=$2`, a.ID, req.BatchID, counts)
		return err
	})
	if err != nil {
		internalErr(w, r, err)
		return
	}
	if !duplicate && len(req.Inventory) > 0 {
		if err := h.storeInventory(r.Context(), a, nil, req.Inventory); err != nil {
			internalErr(w, r, err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "duplicate": duplicate, "accepted": counts})
}

// ---------- renew ----------

func (h *Handler) handleRenew(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	if h.CA == nil {
		writeErr(w, 503, "pki_not_configured", "CA agentów nie jest skonfigurowane.")
		return
	}
	var req struct {
		CSRPEM string `json:"csr_pem"`
	}
	if !decode(w, r, &req, 64<<10) {
		return
	}
	csr, err := pki.ParseCSR([]byte(req.CSRPEM))
	if err != nil {
		writeErr(w, 400, "bad_csr", "Nieprawidłowy CSR.")
		return
	}
	iss, err := h.CA.SignAgentCSR(csr, a.ID, h.CertValidity)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	err = pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO agent_certs (agent_id, serial, fingerprint_sha256, not_before, not_after, reason) VALUES ($1,$2,$3,$4,$5,'renew')`,
			a.ID, iss.Serial, iss.Fingerprint, iss.NotBefore, iss.NotAfter); err != nil {
			return err
		}
		// The previous certificate stays valid until it expires (or is revoked) so that an
		// interrupted renewal never locks the agent out; it is only marked as superseded.
		if _, err := tx.Exec(r.Context(), `UPDATE agent_certs SET superseded_at=now() WHERE fingerprint_sha256=$1`, a.Fingerprint); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE agents SET cert_serial=$2, cert_fingerprint=$3, cert_not_after=$4 WHERE id=$1`, a.ID, iss.Serial, iss.Fingerprint, iss.NotAfter); err != nil {
			return err
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "agent", ActorID: a.ID, IP: clientIP(r), Action: "agent.cert_renew", ObjectType: "agent", ObjectID: a.ID, Result: "ok",
			Details: map[string]any{"cert_serial": iss.Serial, "cert_not_after": iss.NotAfter.Format(time.RFC3339)}})
	})
	if err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"cert_pem": string(iss.CertPEM), "ca_chain_pem": string(h.CA.CertPEM), "cert_serial": iss.Serial, "cert_not_after": iss.NotAfter})
}

// ---------- OTA / self_update package ----------

func (h *Handler) distDir() string {
	if h.DistDir != "" {
		return h.DistDir
	}
	return "/opt/arnet/downloads"
}

func (h *Handler) agentOTARole(r *http.Request) string {
	a := current(r)
	var role string
	_ = h.DB.QueryRow(r.Context(), `
		SELECT lower(COALESCE(modules_status->>'role',''))
		FROM agents WHERE id=$1::uuid`, a.ID).Scan(&role)
	if role == "" {
		role = strings.TrimSpace(strings.ToLower(r.URL.Query().Get("role")))
	}
	return role
}

func (h *Handler) handlePackageMeta(w http.ResponseWriter, r *http.Request) {
	role := h.agentOTARole(r)
	pkg, err := agentpkg.LatestForRole(h.distDir(), role)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	if pkg == nil {
		writeErr(w, 404, "not_found", "Brak paczki agenta na serwerze.")
		return
	}
	if err := agentpkg.EnsureSHA256(pkg); err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"name":          pkg.Name,
		"version":       pkg.Version,
		"size":          pkg.Size,
		"sha256":        pkg.SHA256,
		"kind":          pkg.Kind,
		"agent_role":    role,
		"download_path": "/agent/v1/package/download?name=" + pkg.Name,
	})
}

func (h *Handler) handlePackageDownload(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	// Optional ?name= for OTA ZIP (agent/scan) or operator-deployed MSI/EXE (deploy_msi).
	if name := filepath.Base(strings.TrimSpace(r.URL.Query().Get("name"))); name != "" && name != "." && name != ".." {
		if pkg, err := agentpkg.Resolve(h.distDir(), name); err == nil && pkg != nil {
			_ = pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
				return audit.RecordTx(r.Context(), tx, audit.Entry{
					ActorType: "agent", ActorID: a.ID, IP: clientIP(r),
					Action: "agent.package_download", ObjectType: "agent_package", ObjectID: pkg.Name, Result: "ok",
					Details: map[string]any{"version": pkg.Version, "sha256": pkg.SHA256, "size": pkg.Size, "kind": pkg.Kind},
				})
			})
			ctype := "application/octet-stream"
			if pkg.Kind == agentpkg.KindZip || pkg.Kind == agentpkg.KindScanZip {
				ctype = "application/zip"
			}
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Content-Disposition", `attachment; filename="`+pkg.Name+`"`)
			if pkg.SHA256 != "" {
				w.Header().Set("X-ArNet-Package-SHA256", pkg.SHA256)
			}
			w.Header().Set("X-ArNet-Package-Version", pkg.Version)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Accept-Ranges", "bytes")
			http.ServeFile(w, r, pkg.Path)
			return
		}
		low := strings.ToLower(name)
		if (strings.HasSuffix(low, ".msi") || strings.HasSuffix(low, ".exe")) && !strings.HasPrefix(low, "arnetagent") {
			path := filepath.Join(h.distDir(), name)
			if st, err := os.Stat(path); err == nil && !st.IsDir() {
				_ = pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
					return audit.RecordTx(r.Context(), tx, audit.Entry{
						ActorType: "agent", ActorID: a.ID, IP: clientIP(r),
						Action: "agent.deploy_download", ObjectType: "deploy_package", ObjectID: name, Result: "ok",
						Details: map[string]any{"size": st.Size()},
					})
				})
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Cache-Control", "no-store")
				http.ServeFile(w, r, path)
				return
			}
		}
	}
	role := h.agentOTARole(r)
	pkg, err := agentpkg.LatestForRole(h.distDir(), role)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	if pkg == nil {
		writeErr(w, 404, "not_found", "Brak paczki agenta na serwerze.")
		return
	}
	if err := agentpkg.EnsureSHA256(pkg); err != nil {
		internalErr(w, r, err)
		return
	}
	_ = pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		return audit.RecordTx(r.Context(), tx, audit.Entry{
			ActorType: "agent", ActorID: a.ID, IP: clientIP(r),
			Action: "agent.package_download", ObjectType: "agent_package", ObjectID: pkg.Name, Result: "ok",
			Details: map[string]any{"version": pkg.Version, "sha256": pkg.SHA256, "size": pkg.Size, "kind": pkg.Kind, "agent_role": role},
		})
	})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+pkg.Name+`"`)
	w.Header().Set("X-ArNet-Package-SHA256", pkg.SHA256)
	w.Header().Set("X-ArNet-Package-Version", pkg.Version)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Accept-Ranges", "bytes")
	http.ServeFile(w, r, pkg.Path)
}

func (h *Handler) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	cur := strings.TrimSpace(r.URL.Query().Get("version"))
	role := h.agentOTARole(r)
	pkg, err := agentpkg.LatestForRole(h.distDir(), role)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if pkg == nil || cur == "" || store.CompareVersions(cur, pkg.Version) >= 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := agentpkg.EnsureSHA256(pkg); err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"update_available": true,
		"version":          pkg.Version,
		"name":             pkg.Name,
		"size":             pkg.Size,
		"sha256":           pkg.SHA256,
		"kind":             pkg.Kind,
		"agent_role":       role,
		"download_path":    "/agent/v1/package/download?name=" + pkg.Name,
	})
}

// ---------- background: offline detection ----------

// SweepOffline marks enrolled agents without a heartbeat for OfflineAfter as offline and
// opens one 'agent_offline' alert per agent. Demo agents (enrolled_at IS NULL) are skipped.
func SweepOffline(ctx context.Context, db *pgxpool.Pool) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE agents SET status='offline'
			WHERE status='active' AND enrolled_at IS NOT NULL AND COALESCE(last_heartbeat_at, enrolled_at) < now() - $1::interval
			RETURNING id::text, COALESCE(tenant_id::text,''), hostname`, fmt.Sprintf("%d seconds", int(OfflineAfter/time.Second)))
		if err != nil {
			return err
		}
		type off struct{ id, tenant, host string }
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (off, error) {
			var o off
			return o, r.Scan(&o.id, &o.tenant, &o.host)
		})
		if err != nil {
			return err
		}
		for _, o := range list {
			if _, err := tx.Exec(ctx, `INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, details)
				SELECT NULLIF($2,'')::uuid, $1::uuid, 'agent_offline', 'warning', 'Agent offline: ' || $3, jsonb_build_object('reason','3 brakujące heartbeaty')
				WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE agent_id=$1::uuid AND kind='agent_offline' AND status<>'closed')`, o.id, o.tenant, o.host); err != nil {
				return err
			}
			if err := audit.RecordTx(ctx, tx, audit.Entry{ActorType: "system", ActorID: "agent-monitor", Action: "agent.offline", ObjectType: "agent", ObjectID: o.id, Result: "ok", Details: map[string]any{"hostname": o.host}}); err != nil {
				return err
			}
		}
		n = len(list)
		return nil
	})
	return n, err
}

// ---------- helpers ----------

func clientIP(r *http.Request) string {
	ip := ipallow.FromContext(r.Context())
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

func nullIP(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	// Keep payload bytes aligned with command signatures (no \u003c-style escapes).
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func internalErr(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("agent api internal error", "path", r.URL.Path, "err", err)
	writeErr(w, 500, "internal", "Błąd wewnętrzny serwera.")
}

func decode(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	dec := json.NewDecoder(r.Body)
	// Nie DisallowUnknownFields: agent 0.4.x może wysyłać pola nowsze niż panel 0.2.x
	// (heartbeat/inventory/telemetry) — nieznane pola są ignorowane.
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, 413, "body_too_large", "Zbyt duże żądanie.")
			return false
		}
		writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
		return false
	}
	if dec.More() {
		writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
		return false
	}
	return true
}

func (h *Handler) remoteAuth(r *http.Request) (*remotedesk.Live, string, error) {
	if h.Remote == nil {
		return nil, "", errRemote("unavailable", "remote hub unavailable")
	}
	id := chi.URLParam(r, "id")
	token := strings.TrimSpace(r.Header.Get("X-Arnet-Remote-Token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if id == "" || token == "" {
		return nil, "", errRemote("unauthorized", "session token required")
	}
	a := current(r)
	live := h.Remote.Get(id)
	if live == nil {
		// Hub is process-local; restore durable pending/active rows after server restart.
		live = h.restoreRemoteLive(r.Context(), id, a.ID, token)
	}
	if live == nil || live.AgentID != a.ID {
		return nil, "", errRemote("not_found", "session not found")
	}
	if remotedesk.HashToken(token) != live.TokenHash {
		return nil, "", errRemote("unauthorized", "bad session token")
	}
	return live, id, nil
}

// restoreRemoteLive rebuilds an in-memory Live entry from remote_sessions when the hub
// was cleared (process restart). Frames are empty until the agent uploads again.
func (h *Handler) restoreRemoteLive(ctx context.Context, sessionID, agentID, plainToken string) *remotedesk.Live {
	var dbAgent, tokenHash, status string
	var viewOnly bool
	var expires time.Time
	err := h.DB.QueryRow(ctx, `SELECT agent_id::text, view_only, token_hash, status, expires_at
		FROM remote_sessions WHERE id=$1::uuid`, sessionID).Scan(&dbAgent, &viewOnly, &tokenHash, &status, &expires)
	if err != nil || dbAgent != agentID {
		return nil
	}
	if status != "pending" && status != "active" {
		return nil
	}
	if !expires.After(time.Now()) {
		return nil
	}
	if remotedesk.HashToken(plainToken) != tokenHash {
		return nil
	}
	live := &remotedesk.Live{
		SessionID: sessionID, AgentID: dbAgent, ViewOnly: viewOnly, TokenHash: tokenHash,
	}
	h.Remote.Put(live)
	return live
}

type remoteErr struct{ code, msg string }

func errRemote(code, msg string) error { return remoteErr{code, msg} }
func (e remoteErr) Error() string      { return e.msg }

func (h *Handler) writeRemoteErr(w http.ResponseWriter, err error) {
	if re, ok := err.(remoteErr); ok {
		status := 400
		switch re.code {
		case "unauthorized":
			status = 401
		case "not_found":
			status = 404
		case "unavailable":
			status = 503
		case "ended":
			status = 410
		}
		writeErr(w, status, re.code, re.msg)
		return
	}
	writeErr(w, 500, "internal", "internal error")
}

func (h *Handler) handleRemoteHello(w http.ResponseWriter, r *http.Request) {
	live, id, err := h.remoteAuth(r)
	if err != nil {
		h.writeRemoteErr(w, err)
		return
	}
	var req struct {
		Width         int    `json:"width"`
		Height        int    `json:"height"`
		Note          string `json:"note"`
		Desktop       string `json:"desktop"`
		SecureDesktop bool   `json:"secure_desktop"`
		Phase         string `json:"phase"`
	}
	if !decode(w, r, &req, MaxJSONBody) {
		return
	}
	live.TouchAgent()
	phase := req.Phase
	if phase == "" {
		phase = remotedesk.PhaseSwitching
	}
	live.SetHelperState(req.Desktop, cleanText(req.Note, 500), req.SecureDesktop, phase)
	_, _ = h.DB.Exec(r.Context(), `UPDATE remote_sessions SET status='active', width=$2, height=$3, error=$4 WHERE id=$1::uuid AND status IN ('pending','active')`,
		id, req.Width, req.Height, cleanText(req.Note, 500))
	writeJSON(w, 200, map[string]any{"ok": true, "view_only": live.ViewOnly})
}

func (h *Handler) handleRemoteFrameUpload(w http.ResponseWriter, r *http.Request) {
	live, id, err := h.remoteAuth(r)
	if err != nil {
		h.writeRemoteErr(w, err)
		return
	}
	if live.IsEnded() {
		h.writeRemoteErr(w, errRemote("ended", "session ended"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) < 100 {
		writeErr(w, 400, "bad_frame", "JPEG frame required")
		return
	}
	w0, _ := strconv.Atoi(r.Header.Get("X-Frame-Width"))
	h0, _ := strconv.Atoi(r.Header.Get("X-Frame-Height"))
	desktop := r.Header.Get("X-Helper-Desktop")
	phase := r.Header.Get("X-Stream-Phase")
	secure := strings.EqualFold(r.Header.Get("X-Secure-Desktop"), "1") || strings.EqualFold(r.Header.Get("X-Secure-Desktop"), "true")
	if desktop != "" || phase != "" || secure {
		live.SetHelperState(desktop, "", secure, phase)
	}
	// Dirty-rect upload (VNC-like): X-Frame-Rect: x,y,w,h
	if rect := strings.TrimSpace(r.Header.Get("X-Frame-Rect")); rect != "" {
		parts := strings.Split(rect, ",")
		if len(parts) == 4 {
			x, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
			y, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
			rw, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
			rh, _ := strconv.Atoi(strings.TrimSpace(parts[3]))
			if err := live.ApplyRect(body, x, y, rw, rh, w0, h0); err != nil {
				// Fall back to full-frame replace on composite failure.
				live.SetFrame(body, w0, h0)
			}
		} else {
			live.SetFrame(body, w0, h0)
		}
	} else {
		live.SetFrame(body, w0, h0)
	}
	_, _ = h.DB.Exec(r.Context(), `UPDATE remote_sessions SET last_frame_at=now(), width=CASE WHEN $2>0 THEN $2 ELSE width END, height=CASE WHEN $3>0 THEN $3 ELSE height END, status='active' WHERE id=$1::uuid`, id, w0, h0)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleRemoteAgentWS is the direct agent tunnel for one session (see runAgentRemoteTunnel).
func (h *Handler) handleRemoteAgentWS(w http.ResponseWriter, r *http.Request) {
	h.serveAgentRemoteWS(w, r, false)
}

func (h *Handler) handleRemoteEvents(w http.ResponseWriter, r *http.Request) {
	live, id, err := h.remoteAuth(r)
	if err != nil {
		h.writeRemoteErr(w, err)
		return
	}
	_ = id
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	// Check DB ended
	var status string
	_ = h.DB.QueryRow(r.Context(), `SELECT status FROM remote_sessions WHERE id=$1::uuid`, id).Scan(&status)
	if status == "ended" || status == "expired" || status == "failed" {
		live.MarkEnded()
		writeJSON(w, 200, map[string]any{"ended": true, "events": []any{}})
		return
	}
	waitMs, _ := strconv.Atoi(r.URL.Query().Get("wait_ms"))
	if waitMs > 2500 {
		waitMs = 2500
	}
	var evs []remotedesk.InputEvent
	if waitMs > 0 {
		evs = live.WaitEvents(r.Context(), after, time.Duration(waitMs)*time.Millisecond)
	} else {
		evs = live.TakeEvents(after)
	}
	if live.IsEnded() {
		writeJSON(w, 200, map[string]any{"ended": true, "events": []any{}})
		return
	}
	if evs == nil {
		evs = []remotedesk.InputEvent{}
	}
	writeJSON(w, 200, map[string]any{"ended": false, "events": evs, "view_only": live.ViewOnly})
}

func (h *Handler) handleRemoteBye(w http.ResponseWriter, r *http.Request) {
	live, id, err := h.remoteAuth(r)
	if err != nil {
		h.writeRemoteErr(w, err)
		return
	}
	var req struct {
		Error string `json:"error"`
	}
	_ = decode(w, r, &req, MaxJSONBody)
	st := "ended"
	if req.Error != "" {
		st = "failed"
	}
	_, _ = h.DB.Exec(r.Context(), `UPDATE remote_sessions SET status=$2, ended_at=now(), error=$3 WHERE id=$1::uuid`, id, st, cleanText(req.Error, 500))
	if h.Remote != nil {
		h.Remote.End(id)
	}
	_ = live
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// applySnmpInterfaceResult stores per-interface SNMP counter results from snmp_poll_interfaces command.
// details["interfaces"] is []map with if_index, if_descr, if_speed, in_octets, out_octets.
// payload contains device_id so counters are associated with the right network device.
func applySnmpInterfaceResult(ctx context.Context, tx pgx.Tx, payload json.RawMessage, details map[string]any) error {
	var pl struct {
		DeviceID string `json:"device_id"`
	}
	_ = json.Unmarshal(payload, &pl)
	if pl.DeviceID == "" {
		return nil // no device binding — skip silently
	}
	ifaces, _ := details["interfaces"].([]any)
	if len(ifaces) == 0 {
		return nil
	}
	for _, item := range ifaces {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		idx := int64(0)
		switch v := m["if_index"].(type) {
		case float64:
			idx = int64(v)
		case int64:
			idx = v
		case int:
			idx = int64(v)
		}
		if idx <= 0 {
			continue
		}
		name, _ := m["if_name"].(string)
		descr, _ := m["if_descr"].(string)
		if name == "" {
			name = descr
		}
		toInt64 := func(key string) int64 {
			switch v := m[key].(type) {
			case float64:
				return int64(v)
			case int64:
				return v
			case int:
				return int64(v)
			}
			return 0
		}
		inOct := toInt64("in_octets")
		outOct := toInt64("out_octets")
		inErr := toInt64("in_errors")
		outErr := toInt64("out_errors")
		var speed *int64
		if sv, ok := m["if_speed"]; ok && sv != nil {
			s := toInt64("if_speed")
			speed = &s
		}
		var oper *int
		if _, ok := m["if_oper_status"]; ok {
			o := int(toInt64("if_oper_status"))
			if o > 0 {
				oper = &o
			}
		}
		_, _ = tx.Exec(ctx, `
			INSERT INTO snmp_interface_counters (device_id, if_index, if_name, if_descr, if_speed, if_oper_status, in_octets, out_octets, in_errors, out_errors)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			pl.DeviceID, idx, name, descr, speed, oper, inOct, outOct, inErr, outErr)
	}
	// Housekeeping: drop samples older than 7 days (soft purge, non-blocking).
	_, _ = tx.Exec(ctx, `DELETE FROM snmp_interface_counters WHERE sampled_at < now() - interval '7 days' AND device_id=$1::uuid`, pl.DeviceID)
	return nil
}
