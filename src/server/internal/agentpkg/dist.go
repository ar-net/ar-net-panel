// Package agentpkg discovers Windows agent ZIP packages under the dist directory
// (typically /opt/arnet/downloads) and computes SHA-256 for OTA / self_update.
package agentpkg

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var reZip = regexp.MustCompile(`(?i)^ArNetAgent-(\d+\.\d+\.\d+)-win-x64\.zip$`)
var reScanZip = regexp.MustCompile(`(?i)^ArNetScanServer-(\d+\.\d+\.\d+)-win-x64\.zip$`)
var reMsi = regexp.MustCompile(`(?i)^ArNetAgent-(\d+\.\d+\.\d+)-x64\.msi$`)
var reScanMsi = regexp.MustCompile(`(?i)^ArNetScanServer-(\d+\.\d+\.\d+)-x64\.msi$`)
var reVersion = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,4})$`)

const (
	KindZip     = "zip"
	KindScanZip = "scan_zip"
	KindMsi     = "msi"
	KindScanMsi = "scan_msi"
)

// SupportsSignedUpdates only accepts a known release version, not a prerelease or
// an unparseable value reported by an agent.
func SupportsSignedUpdates(version string) bool {
	m := reVersion.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	return major > 0 || minor > 4 || (minor == 4 && patch >= 3)
}

// Signature reads a bounded DER ECDSA signature. Authenticity is checked by the
// agent, not by the server, which is not the trust anchor.
func Signature(path string) (string, error) {
	f, err := os.Open(path + ".sig")
	if err != nil {
		return "", err
	}
	defer f.Close()
	sig, err := io.ReadAll(io.LimitReader(f, 73))
	if err != nil {
		return "", err
	}
	var value struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &value)
	if err != nil || len(rest) != 0 || len(sig) < 8 || len(sig) > 72 || value.R == nil || value.S == nil || value.R.Sign() <= 0 || value.S.Sign() <= 0 {
		return "", fmt.Errorf("invalid ECDSA signature")
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Info describes one package on disk.
type Info struct {
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Kind     string    `json:"kind"` // zip | msi
	Size     int64     `json:"size"`
	SHA256   string    `json:"sha256"`
	Modified time.Time `json:"modified_at"`
	Path     string    `json:"-"`
}

type cacheEntry struct {
	mtime time.Time
	size  int64
	sha   string
}

var (
	shaMu    sync.Mutex
	shaCache = map[string]cacheEntry{}
)

// KindFromName returns zip, scan_zip, msi, scan_msi, or empty.
func KindFromName(name string) string {
	switch {
	case reZip.MatchString(name):
		return KindZip
	case reScanZip.MatchString(name):
		return KindScanZip
	case reScanMsi.MatchString(name):
		return KindScanMsi
	case reMsi.MatchString(name):
		return KindMsi
	default:
		return ""
	}
}

// VersionFromName extracts 1.2.3 from ArNetAgent-… or ArNetScanServer-… package names.
func VersionFromName(name string) string {
	if m := reZip.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if m := reScanZip.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if m := reScanMsi.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if m := reMsi.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// List returns ZIP and MSI packages sorted newest-first (by mtime, then name).
// SHA256 is left empty — call EnsureSHA256 when a digest is required (OTA / download headers).
// Hashing every package under a large dist directory on each panel request made /agents slow.
func List(dir string) ([]Info, error) {
	return listKind(dir, "")
}

// ListZip returns only win-x64 ZIP packages (OTA / self_update).
func ListZip(dir string) ([]Info, error) {
	return listKind(dir, KindZip)
}

func listKind(dir, kind string) ([]Info, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Info
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		k := KindFromName(name)
		ver := VersionFromName(name)
		if k == "" || ver == "" || strings.Contains(name, "..") {
			continue
		}
		if kind != "" && k != kind {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		path := filepath.Join(dir, name)
		out = append(out, Info{
			Name: name, Version: ver, Kind: k, Size: fi.Size(),
			Modified: fi.ModTime().UTC(), Path: path,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Modified.Equal(out[j].Modified) {
			return out[i].Name > out[j].Name
		}
		return out[i].Modified.After(out[j].Modified)
	})
	return out, nil
}

// EnsureSHA256 fills Info.SHA256 (cached by path+mtime+size). Safe to call repeatedly.
func EnsureSHA256(p *Info) error {
	if p == nil {
		return fmt.Errorf("nil package")
	}
	if p.SHA256 != "" {
		return nil
	}
	sha, err := FileSHA256(p.Path, nil)
	if err != nil {
		return err
	}
	p.SHA256 = sha
	return nil
}

// Latest returns the newest endpoint agent ZIP package or nil (MSI is for interactive install only).
// Does not hash; call EnsureSHA256 when a digest is required.
func Latest(dir string) (*Info, error) {
	list, err := ListZip(dir)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	p := list[0]
	return &p, nil
}

// LatestScanServerZip returns the newest Scan Server OTA ZIP or nil.
func LatestScanServerZip(dir string) (*Info, error) {
	list, err := listKind(dir, KindScanZip)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	p := list[0]
	return &p, nil
}

// LatestForRole returns the OTA ZIP for endpoint agents or scan_server hosts.
func LatestForRole(dir, role string) (*Info, error) {
	if strings.EqualFold(strings.TrimSpace(role), "scan_server") {
		pkg, err := LatestScanServerZip(dir)
		if err != nil {
			return nil, err
		}
		if pkg != nil {
			return pkg, nil
		}
		// Fallback only when scan ZIP is not published yet.
	}
	return Latest(dir)
}

// LatestMsi returns the newest endpoint agent MSI package or nil.
func LatestMsi(dir string) (*Info, error) {
	list, err := listKind(dir, KindMsi)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	p := list[0]
	return &p, nil
}

// LatestScanServerMsi returns the newest Scan Server MSI or nil.
func LatestScanServerMsi(dir string) (*Info, error) {
	list, err := listKind(dir, KindScanMsi)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	p := list[0]
	return &p, nil
}

// FindVersion returns the ZIP package matching version, or nil if absent.
func FindVersion(dir, version string) (*Info, error) {
	list, err := ListZip(dir)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Version == version {
			p := list[i]
			return &p, nil
		}
	}
	return nil, nil
}

// FileSHA256 returns hex SHA-256, cached by path+mtime+size.
func FileSHA256(path string, fi os.FileInfo) (string, error) {
	if fi == nil {
		var err error
		fi, err = os.Stat(path)
		if err != nil {
			return "", err
		}
	}
	key := path
	shaMu.Lock()
	if c, ok := shaCache[key]; ok && c.mtime.Equal(fi.ModTime()) && c.size == fi.Size() {
		sha := c.sha
		shaMu.Unlock()
		return sha, nil
	}
	shaMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	shaMu.Lock()
	shaCache[key] = cacheEntry{mtime: fi.ModTime(), size: fi.Size(), sha: sum}
	shaMu.Unlock()
	return sum, nil
}

// Resolve returns a package by exact name, "latest" (ZIP), "latest.scan.zip", "latest.msi", or "latest.scan.msi".
func Resolve(dir, name string) (*Info, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "latest", "latest.zip":
		return Latest(dir)
	case "latest.scan.zip", "latest-scan.zip":
		return LatestScanServerZip(dir)
	case "latest.msi":
		return LatestMsi(dir)
	case "latest.scan.msi", "latest-scan.msi":
		return LatestScanServerMsi(dir)
	}
	kind := KindFromName(name)
	if kind == "" || VersionFromName(name) == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("bad package name")
	}
	path := filepath.Join(dir, filepath.Base(name))
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return nil, err
	}
	info := &Info{
		Name: filepath.Base(name), Version: VersionFromName(name), Kind: kind, Size: fi.Size(),
		Modified: fi.ModTime().UTC(), Path: path,
	}
	if err := EnsureSHA256(info); err != nil {
		return nil, err
	}
	return info, nil
}
