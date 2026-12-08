package agentpkg

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlaceholdersLength(t *testing.T) {
	if len(LicenseKeyPlaceholder) != 26 {
		t.Fatalf("LICENSE_KEY placeholder len=%d", len(LicenseKeyPlaceholder))
	}
	if len(ServerURLPlaceholder) != 96 {
		t.Fatalf("SERVER_URL placeholder len=%d want 96", len(ServerURLPlaceholder))
	}
}

func TestClientPackageName(t *testing.T) {
	got := ClientPackageName(KindMsi, "0.12.1", "ug-hq")
	if got != "ArNetAgent-0.12.1-ug-hq-x64.msi" {
		t.Fatalf("msi name %q", got)
	}
	scan := ClientPackageName(KindScanMsi, "0.13.12", "ug-hq")
	if scan != "ArNetScanServer-0.13.12-ug-hq-x64.msi" {
		t.Fatalf("scan msi name %q", scan)
	}
	z := ClientPackageName(KindZip, "0.12.1", "ug")
	if z != "ArNetAgent-0.12.1-ug-win-x64.zip" {
		t.Fatalf("zip name %q", z)
	}
}

func TestPersonalizeZIP(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "ArNetAgent-0.9.0-win-x64.zip")
	var raw bytes.Buffer
	zw := zip.NewWriter(&raw)
	w, _ := zw.Create("Install-ArNetAgent.ps1")
	_, _ = w.Write([]byte("# install\n"))
	w2, _ := zw.Create("ArNetAgent.exe")
	_, _ = w2.Write([]byte("MZ"))
	_ = zw.Close()
	if err := os.WriteFile(base, raw.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	key := "AR-ABCDE-FGHIJ-KLMNO-PQRST"
	out, err := PersonalizeZIP(base, PersonalizeInput{
		ServerURL:  "https://panel.example:9443",
		LicenseKey: key,
		TenantSlug: "ug",
		ServerPin:  "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	var cfg InstallConfig
	for _, f := range zr.File {
		names[filepath.Base(f.Name)] = true
		if filepath.Base(f.Name) == "install-config.json" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			if err := json.NewDecoder(rc).Decode(&cfg); err != nil {
				rc.Close()
				t.Fatal(err)
			}
			rc.Close()
		}
	}
	if !names["install-config.json"] || !names["Install-Client.cmd"] || !names["Install-ArNetAgent.ps1"] {
		t.Fatalf("names=%v", names)
	}
	if cfg.LicenseKey != key || cfg.ServerURL != "https://panel.example:9443" || cfg.TenantSlug != "ug" {
		t.Fatalf("cfg=%+v", cfg)
	}
	// Must not leak unexpected fields in a second personalize of already-personalized zip
	out2, err := PersonalizeZIP(mustWriteZip(t, out), PersonalizeInput{
		ServerURL: "https://panel.example:9443", LicenseKey: key, TenantSlug: "ug",
	})
	if err != nil {
		t.Fatal(err)
	}
	zr2, _ := zip.NewReader(bytes.NewReader(out2), int64(len(out2)))
	cfgCount := 0
	for _, f := range zr2.File {
		if filepath.Base(f.Name) == "install-config.json" {
			cfgCount++
		}
	}
	if cfgCount != 1 {
		t.Fatalf("expected 1 install-config.json, got %d", cfgCount)
	}
}

func mustWriteZip(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "re.zip")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPatchMSIPlaceholders(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fake.msi")
	// Synthetic blob with ASCII + UTF-16LE placeholders (not a real MSI — patcher is byte-level).
	var b bytes.Buffer
	b.WriteString("HEAD")
	b.WriteString(ServerURLPlaceholder)
	b.WriteString("MID")
	b.WriteString(LicenseKeyPlaceholder)
	b.WriteString("TAIL")
	b.Write(utf16LE(ServerURLPlaceholder))
	b.Write(utf16LE(LicenseKeyPlaceholder))
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	key := "AR-ABCDE-FGHIJ-KLMNO-PQRST"
	url := "https://192.168.2.9:9443"
	out, err := PatchMSI(path, PersonalizeInput{ServerURL: url, LicenseKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(LicenseKeyPlaceholder)) || bytes.Contains(out, []byte(ServerURLPlaceholder)) {
		t.Fatal("placeholders still present")
	}
	if !bytes.Contains(out, []byte(key)) {
		t.Fatal("license key not embedded")
	}
	if !bytes.Contains(out, []byte(url)) {
		t.Fatal("server url not embedded")
	}
	if len(out) != len(b.Bytes()) {
		t.Fatalf("size changed %d -> %d", len(b.Bytes()), len(out))
	}
}

func TestPatchMSIMissingPlaceholder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.msi")
	_ = os.WriteFile(path, []byte("no placeholders here https://panel.kolbaskowo.local:9443"), 0o644)
	_, err := PatchMSI(path, PersonalizeInput{
		ServerURL: "https://192.168.2.9:9443", LicenseKey: "AR-ABCDE-FGHIJ-KLMNO-PQRST",
	})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestMSIFallbackZIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ArNetAgent-0.9.0-x64.msi")
	_ = os.WriteFile(path, []byte("MSI-BYTES"), 0o644)
	out, err := MSIFallbackZIP(path, PersonalizeInput{
		ServerURL: "https://panel:9443", LicenseKey: "AR-ABCDE-FGHIJ-KLMNO-PQRST", TenantSlug: "ug",
	}, "ArNetAgent-0.9.0-x64.msi")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	foundCmd := false
	for _, f := range zr.File {
		if f.Name == "Install-MSI.cmd" {
			foundCmd = true
			rc, _ := f.Open()
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(rc)
			rc.Close()
			s := buf.String()
			if !strings.Contains(s, "LICENSE_KEY=AR-ABCDE-FGHIJ-KLMNO-PQRST") || !strings.Contains(s, "SERVER_URL=https://panel:9443") {
				t.Fatalf("cmd=%q", s)
			}
		}
	}
	if !foundCmd {
		t.Fatal("missing Install-MSI.cmd")
	}
}
