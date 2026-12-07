// Package config loads server configuration from environment variables and
// secret files (Docker secrets, systemd LoadCredential= or 0600 files).
package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
)

// Config is the runtime configuration.
type Config struct {
	Listen            string
	AgentListen       string
	DBDSN             string
	DBPassword        string
	MigrateDSN        string
	MigratePassword   string
	MasterKey         []byte
	TrustedProxies    []netip.Prefix
	BootstrapPanel    []netip.Prefix
	BootstrapAgent    []netip.Prefix
	PublicURL         string
	DemoData          bool
	AutoMigrate       bool
	CookieInsecure    bool
	HealthAllowedFrom []netip.Prefix
	// Agent PKI (F2). Both empty => agent enrollment disabled (503 pki_not_configured).
	AgentCACertFile string
	AgentCAKeyFile  string
	// SHA-256 pin(s) of the server TLS chain on :8443 shown in the panel install hint (optional).
	AgentServerPin string
	// Katalog z paczkami agenta Windows (ZIP + opcjonalnie caddy-local-root.crt) do pobrania z panelu.
	AgentDistDir string
	// Ścieżka CA Caddy (TLS internal) serwowana jako osobny plik przy instalacji agenta.
	CaddyRootCrt string
	// ECDSA P-256 private key PEM used to sign agent commands (Docker secret).
	CommandSignKeyFile string
	// Workers is "embed" (background loops inside serve) or "external"
	// (serve is HTTP-only; run `arnet-server worker` as a separate process).
	Workers string
	// UploadDir is the filesystem root for user-uploaded attachments (asset and ticket files).
	// Defaults to /var/lib/arnet/uploads when empty.
	UploadDir string
	// AlertLogFile is the path for write_to_file alert action appends.
	// Defaults to /var/log/arnet-alerts.log when empty.
	AlertLogFile string
	// SyslogListen is the UDP+TCP address for the built-in syslog collector.
	// Empty disables the collector. Example: "0.0.0.0:514".
	SyslogListen string
	// SNMPTrapListen is the UDP address for the built-in SNMP trap receiver.
	// Empty disables the receiver. Example: "0.0.0.0:162".
	SNMPTrapListen string
	// NetFlowListen is the UDP address for the built-in NetFlow v5 collector.
	// Empty disables the collector. Example: "0.0.0.0:2055".
	NetFlowListen string
	// NetFlowTenant is the default tenant UUID for aggregates when site CIDR mapping fails.
	NetFlowTenant string
	// IPFIXListen is the UDP address for the built-in IPFIX collector (version 10).
	// Empty disables. Example: "0.0.0.0:4739".
	IPFIXListen string
	// SFlowListen is the UDP address for the built-in sFlow v5 collector.
	// Empty disables. Example: "0.0.0.0:6343".
	SFlowListen string
	// RelayEnabled enables agent dial-out Cloud Relay for remotedesk (NAT traversal).
	RelayEnabled bool
	// IMAPPollEnabled enables the background IMAP → HelpDesk ticket poller.
	IMAPPollEnabled bool
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func envBool(k string, def bool) bool {
	switch strings.ToLower(env(k, "")) {
	case "1", "true", "yes", "tak", "on":
		return true
	case "0", "false", "no", "nie", "off":
		return false
	}
	return def
}

// secret reads VAR, VAR_FILE, or $CREDENTIALS_DIRECTORY/<credName>.
func secret(k, credName string) (string, error) {
	if v := env(k, ""); v != "" {
		return v, nil
	}
	path := env(k+"_FILE", "")
	if path == "" && credName != "" {
		if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
			p := filepath.Join(dir, credName)
			if _, err := os.Stat(p); err == nil {
				path = p
			}
		}
	}
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("config: cannot read %s: %w", k, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// DecodeKey accepts base64 (std/url) or hex encoded 32-byte keys.
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, dec := range []func(string) ([]byte, error){base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString, base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString, hex.DecodeString} {
		if b, err := dec(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("master key must decode (base64/hex) to exactly 32 bytes")
}

// Load reads the configuration. needMasterKey=false for commands that do not touch secrets.
func Load(needMasterKey bool) (*Config, error) {
	c := &Config{
		Listen:      env("ARNET_LISTEN", "127.0.0.1:8080"),
		AgentListen: env("ARNET_AGENT_LISTEN", "127.0.0.1:8081"),
		PublicURL:   env("ARNET_PUBLIC_URL", ""),
		DemoData:    envBool("ARNET_DEMO_DATA", false),
		AutoMigrate: envBool("ARNET_AUTO_MIGRATE", false),
		// Only for local development over plain HTTP. Never in production.
		CookieInsecure: envBool("ARNET_COOKIE_INSECURE", false),
		Workers:        strings.ToLower(env("ARNET_WORKERS", "embed")),
	}
	if c.Workers != "embed" && c.Workers != "external" {
		return nil, fmt.Errorf("config: ARNET_WORKERS must be embed or external")
	}
	var err error
	if c.DBDSN, err = secret("ARNET_DB_DSN", "db-dsn"); err != nil {
		return nil, err
	}
	if c.DBDSN == "" {
		return nil, fmt.Errorf("config: ARNET_DB_DSN (or ARNET_DB_DSN_FILE) is required")
	}
	if c.DBPassword, err = secret("ARNET_DB_PASSWORD", "db-password"); err != nil {
		return nil, err
	}
	if c.MigrateDSN, err = secret("ARNET_MIGRATE_DSN", "migrate-dsn"); err != nil {
		return nil, err
	}
	if c.MigratePassword, err = secret("ARNET_MIGRATE_PASSWORD", "migrate-password"); err != nil {
		return nil, err
	}
	if c.MigrateDSN == "" {
		c.MigrateDSN, c.MigratePassword = c.DBDSN, c.DBPassword
	}
	if c.TrustedProxies, err = ipallow.ParseCIDRs(env("ARNET_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")); err != nil {
		return nil, fmt.Errorf("ARNET_TRUSTED_PROXIES: %w", err)
	}
	if c.BootstrapPanel, err = ipallow.ParseCIDRs(env("ARNET_BOOTSTRAP_PANEL_CIDRS", "")); err != nil {
		return nil, fmt.Errorf("ARNET_BOOTSTRAP_PANEL_CIDRS: %w", err)
	}
	if c.BootstrapAgent, err = ipallow.ParseCIDRs(env("ARNET_BOOTSTRAP_AGENT_CIDRS", "")); err != nil {
		return nil, fmt.Errorf("ARNET_BOOTSTRAP_AGENT_CIDRS: %w", err)
	}
	if c.HealthAllowedFrom, err = ipallow.ParseCIDRs(env("ARNET_HEALTH_ALLOWED", "127.0.0.1/32,::1/128")); err != nil {
		return nil, fmt.Errorf("ARNET_HEALTH_ALLOWED: %w", err)
	}
	c.AgentCACertFile = env("ARNET_AGENT_CA_CERT_FILE", "")
	c.AgentCAKeyFile = env("ARNET_AGENT_CA_KEY_FILE", "")
	if (c.AgentCACertFile == "") != (c.AgentCAKeyFile == "") {
		return nil, fmt.Errorf("config: set both ARNET_AGENT_CA_CERT_FILE and ARNET_AGENT_CA_KEY_FILE (or neither)")
	}
	c.AgentServerPin = strings.ToLower(env("ARNET_AGENT_SERVER_PIN", ""))
	c.AgentDistDir = env("ARNET_AGENT_DIST_DIR", "/opt/arnet/downloads")
	c.CaddyRootCrt = env("ARNET_CADDY_ROOT_CRT", "/opt/arnet/caddy-local-root.crt")
	c.CommandSignKeyFile = env("ARNET_COMMAND_SIGN_KEY_FILE", "")
	c.UploadDir = env("ARNET_UPLOAD_DIR", "/var/lib/arnet/uploads")
	c.AlertLogFile = env("ARNET_ALERT_LOG_FILE", "/var/log/arnet-alerts.log")
	c.SyslogListen = env("ARNET_SYSLOG_LISTEN", "")
	c.SNMPTrapListen = env("ARNET_SNMP_TRAP_LISTEN", "")
	c.NetFlowListen = env("ARNET_NETFLOW_LISTEN", "")
	c.NetFlowTenant = env("ARNET_NETFLOW_TENANT", "")
	c.IPFIXListen = env("ARNET_IPFIX_LISTEN", "")
	c.SFlowListen = env("ARNET_SFLOW_LISTEN", "")
	c.RelayEnabled = envBool("ARNET_RELAY_ENABLED", false)
	c.IMAPPollEnabled = envBool("ARNET_IMAP_POLL_ENABLED", false)
	if needMasterKey {
		mk, err := secret("ARNET_MASTER_KEY", "master-key")
		if err != nil {
			return nil, err
		}
		if mk == "" {
			return nil, fmt.Errorf("config: ARNET_MASTER_KEY_FILE is required (fail-closed)")
		}
		if c.MasterKey, err = DecodeKey(mk); err != nil {
			return nil, err
		}
	}
	return c, nil
}
