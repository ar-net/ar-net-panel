package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "mk")
	os.WriteFile(key, []byte("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"), 0o600)
	pw := filepath.Join(dir, "pw")
	os.WriteFile(pw, []byte("s3cret\n"), 0o600)
	for _, k := range []string{"ARNET_DB_PASSWORD", "ARNET_MIGRATE_DSN", "ARNET_MIGRATE_PASSWORD", "ARNET_MASTER_KEY", "ARNET_TRUSTED_PROXIES", "ARNET_BOOTSTRAP_AGENT_CIDRS"} {
		t.Setenv(k, "")
	}
	t.Setenv("ARNET_DB_DSN", "postgres://arnet_app@db/arnet")
	t.Setenv("ARNET_DB_PASSWORD_FILE", pw)
	t.Setenv("ARNET_MASTER_KEY_FILE", key)
	t.Setenv("ARNET_BOOTSTRAP_PANEL_CIDRS", "1.2.3.4,10.0.0.0/8")
	t.Setenv("ARNET_DEMO_DATA", "tak")
	c, err := Load(true)
	if err != nil {
		t.Fatal(err)
	}
	if c.DBPassword != "s3cret" || len(c.MasterKey) != 32 || len(c.BootstrapPanel) != 2 || !c.DemoData || c.MigrateDSN != c.DBDSN {
		t.Fatalf("%+v", c)
	}
	t.Setenv("ARNET_BOOTSTRAP_PANEL_CIDRS", "bad")
	if _, err := Load(true); err == nil {
		t.Fatal("bad cidr accepted")
	}
	t.Setenv("ARNET_BOOTSTRAP_PANEL_CIDRS", "")
	t.Setenv("ARNET_MASTER_KEY_FILE", "")
	if _, err := Load(true); err == nil {
		t.Fatal("missing master key must fail closed")
	}
	if _, err := DecodeKey("00"); err == nil {
		t.Fatal("short key")
	}
}
