// Command arnet-server is the Ar-Net Control Panel backend.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // Europe/Warsaw available in distroless/static

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentapi"
	"github.com/ar-net/ar-net-panel/server/internal/api"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
	"github.com/ar-net/ar-net-panel/server/internal/config"
	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
	"github.com/ar-net/ar-net-panel/server/internal/pki"
	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
	"github.com/ar-net/ar-net-panel/server/internal/store"
	"github.com/ar-net/ar-net-panel/server/web"
)

// Set via -ldflags "-X main.version=...".
var (
	version = "dev"
	commit  = "none"
)

const usage = `arnet-server — Ar-Net Control Panel

Użycie:
  arnet-server serve                         uruchom serwer (domyślnie)
  arnet-server worker                        pętle integracji (Nakivo, WU, sieć, alerty) — osobny proces
  arnet-server migrate                       wykonaj migracje bazy (rola właściciela/DDL)
  arnet-server admin create --email E [--name N] [--role admin|operator|readonly] [--quiet]
  arnet-server admin reset-password --email E --force [--quiet]
  arnet-server admin reset-mfa --email E
  arnet-server admin unlock --email E
  arnet-server admin list
  arnet-server allowlist list
  arnet-server allowlist add --scope panel|agent --cidr CIDR [--desc OPIS]
  arnet-server audit verify
  arnet-server pki init-ca --cert agent-ca.pem --key agent-ca.key [--cn NAZWA] [--years 10]
  arnet-server pki show --cert agent-ca.pem    wypisz dane i odcisk SHA-256 CA agentów
  arnet-server agent token --tenant default [--ttl 24] [--desc OPIS]   token rejestracji agenta (CLI, audyt)
  arnet-server agent list
  arnet-server agent revoke --id UUID [--reason TEKST]
  arnet-server healthcheck [--url http://127.0.0.1:8080/healthz]
  arnet-server genkey                        wypisz losowy klucz 32 B (base64)
  arnet-server version

Konfiguracja przez zmienne środowiskowe ARNET_* (patrz INSTALL.md).
`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve()
	case "worker":
		err = worker()
	case "migrate":
		err = migrate()
	case "admin":
		err = adminCmd(args[1:])
	case "allowlist":
		err = allowlistCmd(args[1:])
	case "audit":
		err = auditCmd(args[1:])
	case "pki":
		err = pkiCmd(args[1:])
	case "agent":
		err = agentCmd(args[1:])
	case "healthcheck":
		err = healthcheck(args[1:])
	case "genkey":
		b := make([]byte, 32)
		if _, err = rand.Read(b); err == nil {
			fmt.Println(base64.StdEncoding.EncodeToString(b))
		}
	case "version", "--version", "-v":
		fmt.Printf("arnet-server %s (%s)\n", version, commit)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "BŁĄD:", err)
		os.Exit(1)
	}
}

func migrate() error {
	cfg, err := config.Load(false)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	applied, err := store.Migrate(ctx, cfg.MigrateDSN, cfg.MigratePassword)
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		fmt.Println("Migracje: baza jest aktualna.")
	}
	for _, a := range applied {
		fmt.Println("Zastosowano migrację:", a)
	}
	return nil
}

func openStore(ctx context.Context, cfg *config.Config) (*store.Store, error) {
	pool, err := store.Connect(ctx, cfg.DBDSN, cfg.DBPassword)
	if err != nil {
		return nil, err
	}
	return &store.Store{DB: pool}, nil
}

func serve() error {
	cfg, err := config.Load(true)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cfg.AutoMigrate {
		mctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		applied, err := store.Migrate(mctx, cfg.MigrateDSN, cfg.MigratePassword)
		cancel()
		if err != nil {
			return err
		}
		slog.Info("migrations", "applied", applied)
	}
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.DB.Close()
	box, err := secretbox.New(cfg.MasterKey)
	if err != nil {
		return err
	}
	if err := bootstrapAllowlist(ctx, st, "panel", cfg.BootstrapPanel); err != nil {
		return err
	}
	if err := bootstrapAllowlist(ctx, st, "agent", cfg.BootstrapAgent); err != nil {
		return err
	}
	if cfg.DemoData {
		if seeded, err := st.SeedDemo(ctx, time.Now()); err != nil {
			return fmt.Errorf("demo seed: %w", err)
		} else if seeded {
			slog.Info("demo data seeded (tenants 'DEMO …')")
			_ = (&audit.Logger{DB: st.DB}).Record(ctx, audit.Entry{ActorType: "system", ActorID: "demo", Action: "demo.seed", Result: "ok"})
		}
	}
	if n, _ := st.CountAllow(ctx, "panel"); n == 0 {
		slog.Warn("panel IP allowlist is EMPTY — all panel requests will be denied (fail-closed). Use `arnet-server allowlist add`.")
	}
	srv := api.New(cfg, st, box, web.Static(), version)
	if cfg.AgentCACertFile != "" {
		ca, err := pki.LoadFiles(cfg.AgentCACertFile, cfg.AgentCAKeyFile)
		if err != nil {
			return fmt.Errorf("agent CA: %w", err)
		}
		srv.SetCA(ca)
		slog.Info("agent CA loaded", "subject", ca.Cert.Subject.String(), "not_after", ca.Cert.NotAfter)
		if time.Until(ca.Cert.NotAfter) < 90*24*time.Hour {
			slog.Warn("agent CA expires in < 90 days — plan CA rotation", "not_after", ca.Cert.NotAfter)
		}
	} else {
		slog.Warn("agent CA not configured (ARNET_AGENT_CA_CERT_FILE/ARNET_AGENT_CA_KEY_FILE) — agent enrollment disabled")
	}
	if cfg.CommandSignKeyFile != "" {
		signer, err := cmdsign.LoadFile(cfg.CommandSignKeyFile)
		if err != nil {
			return fmt.Errorf("command sign key: %w", err)
		}
		srv.SetCommandSigner(signer)
		slog.Info("command signing key loaded (ECDSA P-256)")
	} else {
		slog.Warn("ARNET_COMMAND_SIGN_KEY_FILE not set — agent commands will be unsigned (modern agents reject them)")
	}
	if cfg.RelayEnabled {
		slog.Info("Cloud Relay dial-out enabled (ARNET_RELAY_ENABLED) — remotedesk prefers agent outbound WS")
	}
	_ = (&audit.Logger{DB: st.DB}).Record(ctx, audit.Entry{ActorType: "system", ActorID: "arnet-server", Action: "system.start", Result: "ok", Details: map[string]any{"version": version, "demo": cfg.DemoData}})

	panel := &http.Server{Addr: cfg.Listen, Handler: srv.PanelHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	agent := &http.Server{Addr: cfg.AgentListen, Handler: srv.AgentHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	errc := make(chan error, 2)
	go func() {
		slog.Info("panel listening", "addr", cfg.Listen, "version", version)
		errc <- panel.ListenAndServe()
	}()
	go func() { slog.Info("agent API listening", "addr", cfg.AgentListen); errc <- agent.ListenAndServe() }()
	if cfg.Workers == "external" {
		slog.Info("background workers disabled (ARNET_WORKERS=external) — run arnet-server worker")
	} else {
		startBackground(ctx, srv, st)
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = panel.Shutdown(sctx)
	_ = agent.Shutdown(sctx)
	slog.Info("shutdown complete")
	return nil
}

// startBackground runs integration loops. serve embeds them unless ARNET_WORKERS=external;
// `arnet-server worker` runs the same loops in a separate process.
func startBackground(ctx context.Context, srv *api.Server, st *store.Store) {
	srv.StartRetentionLoop(ctx)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := agentapi.SweepOffline(ctx, st.DB); err != nil {
					slog.Error("offline sweep", "err", err)
				} else if n > 0 {
					slog.Warn("agents marked offline", "count", n)
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = st.PurgeExpiredSessions(ctx)
			}
		}
	}()
	go func() {
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := st.RunUpdateSchedules(ctx, srv.CmdSigner); err != nil {
					slog.Error("update schedules", "err", err)
				} else if n > 0 {
					slog.Info("update schedules queued commands", "count", n)
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(2 * time.Minute)
		defer t.Stop()
		time.Sleep(20 * time.Second)
		if n, err := srv.RunNetworkDiscovery(ctx); err != nil {
			slog.Error("network discovery", "err", err)
		} else if n > 0 {
			slog.Info("network discovery started", "sites", n)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := srv.RunNetworkDiscovery(ctx); err != nil {
					slog.Error("network discovery", "err", err)
				} else if n > 0 {
					slog.Info("network discovery started", "sites", n)
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		time.Sleep(35 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := srv.RunNetworkChecks(ctx); err != nil {
					slog.Error("network checks", "err", err)
				} else if n > 0 {
					slog.Info("network checks started", "count", n)
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		time.Sleep(45 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := srv.RunAlertNotify(ctx); err != nil {
					slog.Error("alert notify", "err", err)
				} else if n > 0 {
					slog.Info("notifications sent", "count", n)
				}
				if n, err := srv.RunReportSchedules(ctx); err != nil {
					slog.Error("report schedules", "err", err)
				} else if n > 0 {
					slog.Info("report schedules ran", "count", n)
				}
				if n, err := srv.RunRestorePlans(ctx); err != nil {
					slog.Error("restore plans", "err", err)
				} else if n > 0 {
					slog.Info("restore plans advanced", "count", n)
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		time.Sleep(90 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := srv.SyncNakivoJobs(ctx); err != nil {
					slog.Error("nakivo sync", "err", err)
				} else if n > 0 {
					slog.Info("nakivo jobs synced", "count", n)
				}
			}
		}
	}()
	// panel-style dynamic WWW filter lists (external .txt, e.g. CERT.pl).
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		time.Sleep(25 * time.Second)
		if n, err := srv.RefreshDynamicWebFilterLists(ctx); err != nil {
			slog.Error("web filter refresh", "err", err)
		} else if n > 0 {
			slog.Info("web filter lists refreshed", "count", n)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := srv.RefreshDynamicWebFilterLists(ctx); err != nil {
					slog.Error("web filter refresh", "err", err)
				} else if n > 0 {
					slog.Info("web filter lists refreshed", "count", n)
				}
			}
		}
	}()
	// SNMP ifIn/ifOut interface counter polling (Ar-Net Network trendy).
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		time.Sleep(50 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := srv.RunSnmpInterfacePoll(ctx); err != nil {
					slog.Warn("snmp interface poll", "err", err)
				} else if n > 0 {
					slog.Info("snmp interface polls queued", "count", n)
				}
			}
		}
	}()
	// Service change detection (every 5 min).
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		time.Sleep(70 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n := srv.RunServiceChangeDetection(ctx)
				if n > 0 {
					slog.Info("service changes detected", "count", n)
				}
			}
		}
	}()
	// Inventory change alerts (every 10 min).
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		time.Sleep(80 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n := srv.RunInventoryChangeAlerts(ctx)
				if n > 0 {
					slog.Info("inventory change alerts fired", "count", n)
				}
			}
		}
	}()
	// Syslog collector (UDP+TCP).
	if srv.Cfg != nil && srv.Cfg.SyslogListen != "" {
		go srv.RunSyslogCollector(ctx, srv.Cfg.SyslogListen)
	}
	// SNMP trap receiver (UDP).
	if srv.Cfg != nil && srv.Cfg.SNMPTrapListen != "" {
		go srv.RunSNMPTrapReceiver(ctx, srv.Cfg.SNMPTrapListen)
	}
	// NetFlow v5 collector (UDP).
	if srv.Cfg != nil && srv.Cfg.NetFlowListen != "" {
		go srv.RunNetFlowCollector(ctx, srv.Cfg.NetFlowListen, srv.Cfg.NetFlowTenant)
	}
	// IPFIX collector (UDP).
	if srv.Cfg != nil && srv.Cfg.IPFIXListen != "" {
		go srv.RunIPFIXCollector(ctx, srv.Cfg.IPFIXListen, srv.Cfg.NetFlowTenant)
	}
	// sFlow collector (UDP).
	if srv.Cfg != nil && srv.Cfg.SFlowListen != "" {
		go srv.RunSFlowCollector(ctx, srv.Cfg.SFlowListen, srv.Cfg.NetFlowTenant)
	}
	// IMAP poller (HelpDesk email → ticket).
	if srv.Cfg != nil && srv.Cfg.IMAPPollEnabled {
		go func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			time.Sleep(2 * time.Minute)
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if n, err := srv.RunIMAPPoller(ctx); err != nil {
						slog.Warn("imap poller", "err", err)
					} else if n > 0 {
						slog.Info("imap tickets created", "count", n)
					}
				}
			}
		}()
	}
	// HelpDesk SLA auto-escalation (priority bump + notify).
	go func() {
		t := time.NewTicker(3 * time.Minute)
		defer t.Stop()
		time.Sleep(90 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n := srv.RunHelpdeskEscalation(ctx); n > 0 {
					slog.Info("helpdesk sla escalations", "count", n)
				}
			}
		}
	}()
}

// worker runs integration loops without the panel or agent HTTP servers.
// Migrations stay on `serve` so two processes do not race DDL.
func worker() error {
	cfg, err := config.Load(true)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.DB.Close()
	box, err := secretbox.New(cfg.MasterKey)
	if err != nil {
		return err
	}
	srv := api.New(cfg, st, box, web.Static(), version)
	if cfg.CommandSignKeyFile != "" {
		signer, err := cmdsign.LoadFile(cfg.CommandSignKeyFile)
		if err != nil {
			return fmt.Errorf("command sign key: %w", err)
		}
		srv.SetCommandSigner(signer)
	} else {
		slog.Warn("ARNET_COMMAND_SIGN_KEY_FILE not set — worker cannot sign agent commands")
	}
	startBackground(ctx, srv, st)
	health := &http.Server{
		Addr: cfg.Listen,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("worker health listening", "addr", cfg.Listen, "version", version)
		errc <- health.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = health.Shutdown(sctx)
	slog.Info("worker shutdown complete")
	return nil
}

func bootstrapAllowlist(ctx context.Context, st *store.Store, scope string, prefixes []netip.Prefix) error {
	if len(prefixes) == 0 {
		return nil
	}
	n, err := st.CountAllow(ctx, scope)
	if err != nil || n > 0 {
		return err
	}
	return pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
		var list []string
		for _, p := range prefixes {
			if _, err := store.AddAllowTx(ctx, tx, scope, p, "bootstrap (instalator)", ""); err != nil {
				return err
			}
			list = append(list, p.String())
		}
		slog.Info("allowlist bootstrapped", "scope", scope, "cidrs", list)
		return audit.RecordTx(ctx, tx, audit.Entry{ActorType: "system", ActorID: "bootstrap", Action: "ip_allowlist.bootstrap", ObjectType: "scope", ObjectID: scope, Result: "ok", Details: map[string]any{"cidrs": strings.Join(list, ",")}})
	})
}

func cliCtx() (context.Context, context.CancelFunc, *store.Store, *config.Config, error) {
	cfg, err := config.Load(false)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	st, err := openStore(ctx, cfg)
	if err != nil {
		cancel()
		return nil, nil, nil, nil, err
	}
	return ctx, func() { st.DB.Close(); cancel() }, st, cfg, nil
}

func sysAudit(ctx context.Context, tx pgx.Tx, action, objType, objID string, details map[string]any) error {
	host, _ := os.Hostname()
	if details == nil {
		details = map[string]any{}
	}
	details["host"] = host
	return audit.RecordTx(ctx, tx, audit.Entry{ActorType: "system", ActorID: "cli", Action: action, ObjectType: objType, ObjectID: objID, Result: "ok", Details: details})
}

func adminCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("brak podkomendy admin (create|reset-password|reset-mfa|unlock|list)")
	}
	fs := flag.NewFlagSet("admin "+args[0], flag.ContinueOnError)
	email := fs.String("email", "", "adres e-mail (login)")
	name := fs.String("name", "", "nazwa wyświetlana")
	role := fs.String("role", auth.RoleAdmin, "rola: admin|operator|readonly|client")
	quiet := fs.Bool("quiet", false, "wypisz tylko hasło jednorazowe")
	force := fs.Bool("force", false, "potwierdź reset hasła (nadpisuje hash; MFA bez zmian)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	ctx, done, st, _, err := cliCtx()
	if err != nil {
		return err
	}
	defer done()
	e := strings.ToLower(strings.TrimSpace(*email))
	if args[0] == "list" {
		users, err := st.ListUsers(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			fmt.Printf("%-36s %-32s %-9s totp=%-5v disabled=%v\n", u.ID, u.Email, u.Role, u.TOTPEnabled, u.Disabled)
		}
		return nil
	}
	if e == "" || !strings.Contains(e, "@") {
		return errors.New("wymagany poprawny --email")
	}
	switch args[0] {
	case "create":
		if !auth.ValidRole(*role) {
			return errors.New("nieprawidłowa rola")
		}
		pw := auth.GeneratePassword(20)
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			id, err := store.CreateUserTx(ctx, tx, e, *name, *role, hash, "", "")
			if err != nil {
				return err
			}
			return sysAudit(ctx, tx, "user.create", "user", id, map[string]any{"email": e, "role": *role})
		})
		if err != nil {
			if strings.Contains(err.Error(), "users_email_key") {
				return fmt.Errorf("użytkownik %s już istnieje (użyj: admin reset-password)", e)
			}
			return err
		}
		printPassword(*quiet, e, pw)
	case "reset-password":
		if !*force {
			return errors.New("reset hasła wymaga --force (nadpisuje istniejący hash; użytkownik straci bieżące hasło). MFA nie jest resetowane. Przykład: admin reset-password --email E --force")
		}
		u, err := st.UserByEmail(ctx, e)
		if err != nil {
			return fmt.Errorf("nie znaleziono %s", e)
		}
		pw := auth.GeneratePassword(20)
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			if err := store.SetPasswordTx(ctx, tx, u.ID, hash, true); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, u.ID); err != nil {
				return err
			}
			return sysAudit(ctx, tx, "user.reset_password", "user", u.ID, map[string]any{"email": e, "forced": true})
		})
		if err != nil {
			return err
		}
		printPassword(*quiet, e, pw)
	case "reset-mfa":
		u, err := st.UserByEmail(ctx, e)
		if err != nil {
			return fmt.Errorf("nie znaleziono %s", e)
		}
		if err := pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			if err := store.ResetMFATx(ctx, tx, u.ID); err != nil {
				return err
			}
			return sysAudit(ctx, tx, "user.reset_mfa", "user", u.ID, map[string]any{"email": e})
		}); err != nil {
			return err
		}
		fmt.Println("TOTP zresetowane — użytkownik skonfiguruje je ponownie przy następnym logowaniu.")
	case "unlock":
		u, err := st.UserByEmail(ctx, e)
		if err != nil {
			return fmt.Errorf("nie znaleziono %s", e)
		}
		if err := pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=$1`, u.ID); err != nil {
				return err
			}
			return sysAudit(ctx, tx, "user.unlock", "user", u.ID, map[string]any{"email": e})
		}); err != nil {
			return err
		}
		fmt.Println("Konto odblokowane.")
	default:
		return fmt.Errorf("nieznana podkomenda admin %q", args[0])
	}
	return nil
}

func printPassword(quiet bool, email, pw string) {
	if quiet {
		fmt.Println(pw)
		return
	}
	fmt.Printf("\nKonto: %s\nHasło jednorazowe: %s\n\nPrzy pierwszym logowaniu panel wymusi konfigurację TOTP i zmianę hasła.\nHasło wyświetlane jest tylko raz — nie jest nigdzie zapisywane.\n", email, pw)
}

func allowlistCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("brak podkomendy allowlist (list|add)")
	}
	fs := flag.NewFlagSet("allowlist", flag.ContinueOnError)
	scope := fs.String("scope", "panel", "panel|agent")
	cidr := fs.String("cidr", "", "CIDR lub adres IP")
	desc := fs.String("desc", "dodano z CLI (break-glass)", "opis")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	ctx, done, st, _, err := cliCtx()
	if err != nil {
		return err
	}
	defer done()
	switch args[0] {
	case "list":
		list, err := st.ListAllow(ctx)
		if err != nil {
			return err
		}
		for _, e := range list {
			fmt.Printf("%-6s %-20s enabled=%-5v %s (%s)\n", e.Scope, e.CIDR, e.Enabled, e.Description, e.CreatedBy)
		}
		return nil
	case "add":
		if *scope != "panel" && *scope != "agent" {
			return errors.New("--scope musi być panel lub agent")
		}
		p, err := ipallow.ParseCIDR(*cidr)
		if err != nil {
			return err
		}
		if err := api.ValidateAllowPrefix(p); err != nil {
			return err
		}
		if err := pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			id, err := store.AddAllowTx(ctx, tx, *scope, p, *desc, "")
			if err != nil {
				return err
			}
			return sysAudit(ctx, tx, "ip_allowlist.add", "ip_allowlist", id, map[string]any{"scope": *scope, "cidr": p.String()})
		}); err != nil {
			return err
		}
		fmt.Printf("Dodano %s (%s). Zmiana zadziała w ciągu ~30 s.\n", p, *scope)
		return nil
	}
	return fmt.Errorf("nieznana podkomenda allowlist %q", args[0])
}

func auditCmd(args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("użycie: arnet-server audit verify")
	}
	ctx, done, st, _, err := cliCtx()
	if err != nil {
		return err
	}
	defer done()
	res, err := (&audit.Logger{DB: st.DB}).VerifyAll(ctx)
	if err != nil {
		return err
	}
	if !res.OK {
		return fmt.Errorf("ŁAŃCUCH AUDYTU USZKODZONY: seq=%d: %s", res.BrokenAt, res.Error)
	}
	fmt.Printf("Audit OK: %d wpisów, ostatni hash %s\n", res.Count, res.LastHash)
	return nil
}

func healthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	def := "http://127.0.0.1:8080/healthz"
	if l := os.Getenv("ARNET_LISTEN"); l != "" {
		port := l[strings.LastIndex(l, ":")+1:]
		def = "http://127.0.0.1:" + port + "/healthz"
	}
	url := fs.String("url", def, "adres healthz")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get(*url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("healthz status %d", resp.StatusCode)
	}
	return nil
}

func pkiCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("brak podkomendy pki (init-ca|show)")
	}
	fs := flag.NewFlagSet("pki "+args[0], flag.ContinueOnError)
	certPath := fs.String("cert", "agent-ca.pem", "plik certyfikatu CA (PEM)")
	keyPath := fs.String("key", "agent-ca.key", "plik klucza CA (PEM, 0400)")
	cn := fs.String("cn", "Ar-Net Agent CA", "Common Name")
	years := fs.Int("years", 10, "ważność CA w latach")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "init-ca":
		for _, p := range []string{*certPath, *keyPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s już istnieje — nie nadpisuję (rotacja CA: patrz docs/AGENT-F2.md)", p)
			}
		}
		c, k, err := pki.GenerateCA(*cn, time.Duration(*years)*365*24*time.Hour)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*keyPath, k, 0o400); err != nil {
			return err
		}
		if err := os.WriteFile(*certPath, c, 0o644); err != nil {
			return err
		}
		fmt.Println("Utworzono CA agentów:", *certPath, *keyPath)
		return nil
	case "show":
		b, err := os.ReadFile(*certPath)
		if err != nil {
			return err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return errors.New("brak bloku PEM")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		fmt.Printf("Podmiot:      %s\nWażny do:     %s\nSHA-256 cert: %s\nSHA-256 SPKI: %s\n", c.Subject, c.NotAfter.Format(time.RFC3339), pki.Fingerprint(c.Raw), hex.EncodeToString(spki[:]))
		return nil
	}
	return fmt.Errorf("nieznana podkomenda pki: %s", args[0])
}

func agentCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("brak podkomendy agent (token|list|revoke)")
	}
	fs := flag.NewFlagSet("agent "+args[0], flag.ContinueOnError)
	tenant := fs.String("tenant", "default", "slug klienta (tenant)")
	ttl := fs.Int("ttl", 24, "ważność tokenu w godzinach (1–24)")
	desc := fs.String("desc", "", "opis")
	id := fs.String("id", "", "UUID agenta")
	reason := fs.String("reason", "cli", "powód odwołania")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	ctx, done, st, _, err := cliCtx()
	if err != nil {
		return err
	}
	defer done()
	switch args[0] {
	case "token":
		if *ttl < 1 || *ttl > 24 {
			return errors.New("--ttl musi być w zakresie 1–24")
		}
		tok := "arnet-enr-" + auth.RandomToken(24)
		exp := time.Now().Add(time.Duration(*ttl) * time.Hour)
		err := pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			var tid, tokID string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE slug=$1`, *tenant).Scan(&tid); err != nil {
				return fmt.Errorf("nie znaleziono klienta %q", *tenant)
			}
			if err := tx.QueryRow(ctx, `INSERT INTO enrollment_tokens (tenant_id, token_hash, description, expires_at) VALUES ($1,$2,$3,$4) RETURNING id::text`,
				tid, auth.HashToken(tok), strings.TrimSpace(*desc), exp).Scan(&tokID); err != nil {
				return err
			}
			return sysAudit(ctx, tx, "enrollment_token.create", "enrollment_token", tokID, map[string]any{"tenant": *tenant, "ttl_hours": *ttl})
		})
		if err != nil {
			return err
		}
		fmt.Println(tok)
		fmt.Fprintf(os.Stderr, "Ważny do %s (jednorazowy).\n", exp.Format(time.RFC3339))
	case "list":
		list, err := st.ListAgents(ctx, "", "")
		if err != nil {
			return err
		}
		for _, a := range list {
			hb := "—"
			if a.LastHeartbeat != nil {
				hb = a.LastHeartbeat.Format(time.RFC3339)
			}
			fmt.Printf("%-36s %-20s %-24s %-8s %-8s online=%-5v hb=%s\n", a.ID, a.Client, a.Hostname, a.AgentVersion, a.Status, a.Online, hb)
		}
	case "revoke":
		err := pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error {
			host, err := store.RevokeAgentTx(ctx, tx, *id, *reason)
			if err != nil {
				return err
			}
			return sysAudit(ctx, tx, "agent.revoke", "agent", *id, map[string]any{"hostname": host, "reason": *reason})
		})
		if err != nil {
			return err
		}
		fmt.Println("Agent odwołany:", *id)
	default:
		return fmt.Errorf("nieznana podkomenda agent: %s", args[0])
	}
	return nil
}
