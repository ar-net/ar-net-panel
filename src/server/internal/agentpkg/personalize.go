package agentpkg

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// Fixed-width tokens baked into WiX Package.wxs for in-place MSI personalization
// (Linux panel has no Windows Installer API / msitools dependency).
const (
	LicenseKeyPlaceholder = "AR-00000-00000-00000-00000"
	// ServerURLPlaceholder is exactly 96 ASCII characters (see TestPlaceholdersLength).
	ServerURLPlaceholder = "https://arnet-server-url-placeholder.invalid:9443/______________________________________________"
	// LegacyServerURLPlaceholder keeps older MSI builds personalizable after the 9443 cutover.
	LegacyServerURLPlaceholder = "https://arnet-server-url-placeholder.invalid:8443/______________________________________________"
)

// InstallConfig is written into personalized ZIP as install-config.json.
type InstallConfig struct {
	ServerURL  string `json:"server_url"`
	LicenseKey string `json:"license_key"`
	ServerPin  string `json:"server_pin,omitempty"`
	TenantSlug string `json:"tenant_slug,omitempty"`
	TenantName string `json:"tenant_name,omitempty"`
	AgentRole  string `json:"agent_role,omitempty"` // endpoint (default) | scan_server
}

// PersonalizeInput holds connection parameters for a tenant package.
type PersonalizeInput struct {
	ServerURL  string
	LicenseKey string
	ServerPin  string
	TenantSlug string
	TenantName string
	AgentRole  string // endpoint | scan_server
}

func (in PersonalizeInput) validate() error {
	in.ServerURL = strings.TrimRight(strings.TrimSpace(in.ServerURL), "/")
	in.LicenseKey = strings.TrimSpace(strings.ToUpper(in.LicenseKey))
	if in.ServerURL == "" || !strings.HasPrefix(strings.ToLower(in.ServerURL), "https://") {
		return fmt.Errorf("server_url must be https://…")
	}
	if len(in.LicenseKey) != len(LicenseKeyPlaceholder) || !strings.HasPrefix(in.LicenseKey, "AR-") {
		return fmt.Errorf("license_key must be AR-XXXXX-XXXXX-XXXXX-XXXXX")
	}
	if len(in.ServerURL) > len(ServerURLPlaceholder) {
		return fmt.Errorf("server_url exceeds %d chars", len(ServerURLPlaceholder))
	}
	return nil
}

func (in PersonalizeInput) normalized() PersonalizeInput {
	out := in
	out.ServerURL = strings.TrimRight(strings.TrimSpace(in.ServerURL), "/")
	out.LicenseKey = strings.TrimSpace(strings.ToUpper(in.LicenseKey))
	out.ServerPin = strings.TrimSpace(strings.ToLower(in.ServerPin))
	out.TenantSlug = strings.TrimSpace(in.TenantSlug)
	out.TenantName = strings.TrimSpace(in.TenantName)
	out.AgentRole = strings.ToLower(strings.TrimSpace(in.AgentRole))
	if out.AgentRole != "scan_server" {
		out.AgentRole = "endpoint"
	}
	return out
}

func safeSlug(slug, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(slug))
	if s == "" {
		s = strings.ToLower(strings.TrimSpace(fallback))
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "client"
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// ClientPackageName returns a download filename for the personalized package.
func ClientPackageName(kind, version, slug string) string {
	s := safeSlug(slug, "client")
	ver := strings.TrimSpace(version)
	if ver == "" {
		ver = "latest"
	}
	switch kind {
	case KindScanMsi:
		return fmt.Sprintf("ArNetScanServer-%s-%s-x64.msi", ver, s)
	case KindMsi:
		return fmt.Sprintf("ArNetAgent-%s-%s-x64.msi", ver, s)
	default:
		return fmt.Sprintf("ArNetAgent-%s-%s-win-x64.zip", ver, s)
	}
}

func padReplace(oldToken, newValue string) (string, error) {
	if len(newValue) > len(oldToken) {
		return "", fmt.Errorf("value %d chars exceeds placeholder %d", len(newValue), len(oldToken))
	}
	return newValue + strings.Repeat(" ", len(oldToken)-len(newValue)), nil
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

func countAndReplace(buf []byte, oldToken, newValue string) (int, error) {
	padded, err := padReplace(oldToken, newValue)
	if err != nil {
		return 0, err
	}
	total := 0
	if c := bytes.Count(buf, []byte(oldToken)); c > 0 {
		copy(buf, bytes.ReplaceAll(buf, []byte(oldToken), []byte(padded)))
		total += c
	}
	oldU, newU := utf16LE(oldToken), utf16LE(padded)
	if c := bytes.Count(buf, oldU); c > 0 {
		copy(buf, bytes.ReplaceAll(buf, oldU, newU))
		total += c
	}
	return total, nil
}

// knownServerURLFallbacks are DefaultServerUrl values from historical agent builds
// (replaced in-place when the new URL fits).
var knownServerURLFallbacks = []string{
	ServerURLPlaceholder,
	LegacyServerURLPlaceholder,
	"https://panel.kolbaskowo.local:9443",
	"https://panel.kolbaskowo.local:8443",
	"https://panel.firma.pl:9443",
	"https://panel.firma.pl:8443",
}

// patchMSIBuffer embeds SERVER_URL and LICENSE_KEY into an MSI byte slice in place.
func patchMSIBuffer(buf []byte, in PersonalizeInput) error {
	keyN, err := countAndReplace(buf, LicenseKeyPlaceholder, in.LicenseKey)
	if err != nil {
		return err
	}
	if keyN == 0 {
		return fmt.Errorf("msi missing LICENSE_KEY placeholder %s — rebuild agent MSI with current Package.wxs", LicenseKeyPlaceholder)
	}

	urlPatched := false
	for _, cand := range knownServerURLFallbacks {
		if !bytes.Contains(buf, []byte(cand)) && !bytes.Contains(buf, utf16LE(cand)) {
			continue
		}
		if len(in.ServerURL) > len(cand) {
			continue
		}
		n, err := countAndReplace(buf, cand, in.ServerURL)
		if err != nil {
			return err
		}
		if n > 0 {
			urlPatched = true
			break
		}
	}
	if !urlPatched {
		if !bytes.Contains(buf, []byte(in.ServerURL)) && !bytes.Contains(buf, utf16LE(in.ServerURL)) {
			return fmt.Errorf("msi missing SERVER_URL placeholder — rebuild agent MSI or pass a shorter URL")
		}
	}
	return nil
}

// PatchMSI embeds SERVER_URL and LICENSE_KEY into a base MSI by replacing fixed-width
// placeholders (or a known build-time DefaultServerUrl of equal-or-greater length).
func PatchMSI(basePath string, in PersonalizeInput) ([]byte, error) {
	in = in.normalized()
	if err := in.validate(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(basePath)
	if err != nil {
		return nil, err
	}
	buf := append([]byte(nil), raw...)
	if err := patchMSIBuffer(buf, in); err != nil {
		return nil, err
	}
	return buf, nil
}

// PatchMSIFile copies base MSI to destPath and patches placeholders on disk.
func PatchMSIFile(basePath, destPath string, in PersonalizeInput) error {
	in = in.normalized()
	if err := in.validate(); err != nil {
		return err
	}
	partial := destPath + ".partial"
	_ = os.Remove(partial)
	raw, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	if err := patchMSIBuffer(raw, in); err != nil {
		return err
	}
	if err := os.WriteFile(partial, raw, 0o640); err != nil {
		return err
	}
	return os.Rename(partial, destPath)
}

// PersonalizeZIPTo copies a base agent ZIP into w and injects install-config.json + Install-Client.cmd.
// Streams entry-by-entry — never buffers the whole archive in memory (critical for ~150MB packages).
func PersonalizeZIPTo(w io.Writer, basePath string, in PersonalizeInput) error {
	in = in.normalized()
	if err := in.validate(); err != nil {
		return err
	}
	zr, err := zip.OpenReader(basePath)
	if err != nil {
		return err
	}
	defer zr.Close()

	cfg := InstallConfig{
		ServerURL:  in.ServerURL,
		LicenseKey: in.LicenseKey,
		ServerPin:  in.ServerPin,
		TenantSlug: in.TenantSlug,
		TenantName: in.TenantName,
		AgentRole:  in.AgentRole,
	}
	cfgJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	cfgJSON = append(cfgJSON, '\n')

	cmd := []byte("@echo off\r\n" +
		"REM Ar-Net Agent — silent install for this client (params in install-config.json)\r\n" +
		"cd /d \"%~dp0\"\r\n" +
		"powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0Install-ArNetAgent.ps1\"\r\n" +
		"exit /b %ERRORLEVEL%\r\n")

	zw := zip.NewWriter(w)
	skip := map[string]bool{
		"install-config.json": true,
		"Install-Client.cmd":  true,
		"INSTALL-CLIENT.CMD":  true,
	}
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if skip[base] || skip[f.Name] {
			continue
		}
		if err := copyZipEntry(zw, f); err != nil {
			_ = zw.Close()
			return err
		}
	}
	if err := writeZipFile(zw, "install-config.json", cfgJSON); err != nil {
		_ = zw.Close()
		return err
	}
	if err := writeZipFile(zw, "Install-Client.cmd", cmd); err != nil {
		_ = zw.Close()
		return err
	}
	return zw.Close()
}

// PersonalizeZIPFile writes a personalized ZIP to destPath (atomic via .partial rename).
func PersonalizeZIPFile(basePath, destPath string, in PersonalizeInput) error {
	partial := destPath + ".partial"
	_ = os.Remove(partial)
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	err = PersonalizeZIPTo(f, basePath, in)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(partial)
		return err
	}
	return os.Rename(partial, destPath)
}

// PersonalizeZIP copies a base agent ZIP and injects install-config.json + Install-Client.cmd.
// Prefer PersonalizeZIPFile / PersonalizeZIPTo for large packages to avoid OOM.
func PersonalizeZIP(basePath string, in PersonalizeInput) ([]byte, error) {
	var buf bytes.Buffer
	if err := PersonalizeZIPTo(&buf, basePath, in); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func copyZipEntry(zw *zip.Writer, f *zip.File) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	w, err := zw.Create(f.Name)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, rc)
	return err
}

func writeZipFile(zw *zip.Writer, name string, data []byte) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// MSIFallbackZIPTo wraps a base MSI into w as a ZIP with Install-MSI.cmd (legacy MSI).
func MSIFallbackZIPTo(w io.Writer, baseMSIPath string, in PersonalizeInput, msiName string) error {
	in = in.normalized()
	if err := in.validate(); err != nil {
		return err
	}
	if msiName == "" {
		msiName = filepath.Base(baseMSIPath)
	}
	pinArg := ""
	if in.ServerPin != "" {
		pinArg = " SERVER_PIN=" + in.ServerPin
	}
	cmd := fmt.Sprintf("@echo off\r\n"+
		"REM Personalized Ar-Net Agent MSI launcher (legacy base without LICENSE_KEY placeholder)\r\n"+
		"cd /d \"%%~dp0\"\r\n"+
		"msiexec /i \"%%~dp0%s\" /qn SERVER_URL=%s LICENSE_KEY=%s%s\r\n"+
		"exit /b %%ERRORLEVEL%%\r\n", msiName, in.ServerURL, in.LicenseKey, pinArg)

	cfg, err := json.MarshalIndent(InstallConfig{
		ServerURL: in.ServerURL, LicenseKey: in.LicenseKey, ServerPin: in.ServerPin,
		TenantSlug: in.TenantSlug, TenantName: in.TenantName, AgentRole: in.AgentRole,
	}, "", "  ")
	if err != nil {
		return err
	}

	zw := zip.NewWriter(w)
	src, err := os.Open(baseMSIPath)
	if err != nil {
		_ = zw.Close()
		return err
	}
	entry, err := zw.Create(msiName)
	if err != nil {
		_ = src.Close()
		_ = zw.Close()
		return err
	}
	_, copyErr := io.Copy(entry, src)
	_ = src.Close()
	if copyErr != nil {
		_ = zw.Close()
		return copyErr
	}
	if err := writeZipFile(zw, "Install-MSI.cmd", []byte(cmd)); err != nil {
		_ = zw.Close()
		return err
	}
	if err := writeZipFile(zw, "install-config.json", append(cfg, '\n')); err != nil {
		_ = zw.Close()
		return err
	}
	return zw.Close()
}

// MSIFallbackZIPFile writes the legacy MSI fallback ZIP to destPath.
func MSIFallbackZIPFile(baseMSIPath, destPath string, in PersonalizeInput, msiName string) error {
	partial := destPath + ".partial"
	_ = os.Remove(partial)
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	err = MSIFallbackZIPTo(f, baseMSIPath, in, msiName)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(partial)
		return err
	}
	return os.Rename(partial, destPath)
}

// MSIFallbackZIP wraps a base MSI with Install-MSI.cmd that passes public properties
// when the MSI binary cannot be patched (legacy package without placeholders).
func MSIFallbackZIP(baseMSIPath string, in PersonalizeInput, msiName string) ([]byte, error) {
	var buf bytes.Buffer
	if err := MSIFallbackZIPTo(&buf, baseMSIPath, in, msiName); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
