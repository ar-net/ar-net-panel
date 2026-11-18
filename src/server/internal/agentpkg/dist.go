// Package agentpkg discovers Windows agent ZIP packages under the dist directory
// (typically /opt/arnet/downloads) and computes SHA-256 for OTA / self_update.
package agentpkg

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var reZip = regexp.MustCompile(`(?i)^ArNetAgent-(\d+\.\d+\.\d+)-win-x64\.zip$`)

// Info describes one package on disk.
type Info struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Modified  time.Time `json:"modified_at"`
	Path      string    `json:"-"`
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

// VersionFromName extracts 1.2.3 from ArNetAgent-1.2.3-win-x64.zip.
func VersionFromName(name string) string {
	m := reZip.FindStringSubmatch(name)
	if m == nil {
		return ""
	}
	return m[1]
}

// List returns packages sorted newest-first (by mtime, then name).
func List(dir string) ([]Info, error) {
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
		ver := VersionFromName(name)
		if ver == "" || strings.Contains(name, "..") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		path := filepath.Join(dir, name)
		sha, err := FileSHA256(path, fi)
		if err != nil {
			continue
		}
		out = append(out, Info{
			Name: name, Version: ver, Size: fi.Size(), SHA256: sha,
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

// Latest returns the newest package or nil.
func Latest(dir string) (*Info, error) {
	list, err := List(dir)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	p := list[0]
	return &p, nil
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

// Resolve returns a package by exact name or "latest".
func Resolve(dir, name string) (*Info, error) {
	if name == "" || name == "latest" {
		return Latest(dir)
	}
	if VersionFromName(name) == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("bad package name")
	}
	path := filepath.Join(dir, filepath.Base(name))
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return nil, err
	}
	sha, err := FileSHA256(path, fi)
	if err != nil {
		return nil, err
	}
	return &Info{
		Name: filepath.Base(name), Version: VersionFromName(name), Size: fi.Size(),
		SHA256: sha, Modified: fi.ModTime().UTC(), Path: path,
	}, nil
}
