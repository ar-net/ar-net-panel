// Package webfilter implements Axence-style static/dynamic WWW block lists.
package webfilter

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const (
	// MaxFetchBytes matches Axence (~10 MB); bytes beyond the cap are dropped.
	MaxFetchBytes = 10 << 20
	// MaxPatternsPerList caps cached / expanded patterns per list.
	MaxPatternsPerList = 100_000
	// MaxPatternsToAgent caps total website patterns pushed in activity_policy.
	MaxPatternsToAgent = 20_000
	CertPLExampleURL   = "https://hole.cert.pl/domains/v2/domains.txt"
)

// ParsePatternsText splits a .txt body into host/IP patterns (one per line).
// Skips blank lines and # comments. Does not require a trailing newline.
func ParsePatternsText(body string) []string {
	sc := bufio.NewScanner(strings.NewReader(body))
	// Allow long domain lines (CERT entries are short; keep headroom).
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	out := make([]string, 0, 256)
	seen := make(map[string]struct{}, 256)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// hosts-style "ip host" → take last token if first looks like IP/hosts directive
		if fields := strings.Fields(line); len(fields) >= 2 && looksLikeIP(fields[0]) {
			line = fields[len(fields)-1]
		}
		line = normalizePattern(line)
		if line == "" {
			continue
		}
		key := strings.ToLower(line)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, line)
		if len(out) >= MaxPatternsPerList {
			break
		}
	}
	return out
}

func looksLikeIP(s string) bool {
	if s == "0.0.0.0" || s == "127.0.0.1" {
		return true
	}
	dots, digits := 0, 0
	for _, r := range s {
		if r == '.' {
			dots++
			continue
		}
		if !unicode.IsDigit(r) {
			return false
		}
		digits++
	}
	return dots == 3 && digits > 0
}

func normalizePattern(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.Trim(s, ".")
	if s == "" {
		return ""
	}
	// Allow * wildcards (Axence) and alnum / . / - / :
	for _, r := range s {
		ok := unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '.' || r == '-' || r == '*' || r == '?' || r == ':'
		if !ok {
			return ""
		}
	}
	if len(s) > 253 {
		return ""
	}
	return s
}

// ValidateExternalURL requires http(s) and a .txt path (Axence requirement).
func ValidateExternalURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("external_url wymagany dla listy dynamicznej")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("nieprawidłowy URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL musi być http lub https")
	}
	path := strings.ToLower(u.Path)
	if !strings.HasSuffix(path, ".txt") {
		return fmt.Errorf("plik listy musi mieć rozszerzenie .txt (jak w Axence)")
	}
	return nil
}

// FetchResult is the outcome of downloading a dynamic list.
type FetchResult struct {
	Patterns    []string
	Status      string // ok | not_modified | truncated | error
	Error       string
	ETag        string
	ContentHash string
	BytesRead   int
}

// FetchURL downloads up to MaxFetchBytes from urlStr and parses patterns.
func FetchURL(ctx context.Context, client *http.Client, urlStr, prevETag string) FetchResult {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return FetchResult{Status: "error", Error: err.Error()}
	}
	req.Header.Set("User-Agent", "ArNet-Panel-WebFilter/1.0")
	req.Header.Set("Accept", "text/plain,*/*")
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{Status: "error", Error: err.Error()}
	}
	defer resp.Body.Close()
	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	if resp.StatusCode == http.StatusNotModified {
		return FetchResult{Status: "not_modified", ETag: etag}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return FetchResult{Status: "error", Error: fmt.Sprintf("HTTP %d", resp.StatusCode), ETag: etag}
	}
	limited := io.LimitReader(resp.Body, MaxFetchBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return FetchResult{Status: "error", Error: err.Error(), ETag: etag}
	}
	truncated := false
	if len(raw) > MaxFetchBytes {
		raw = raw[:MaxFetchBytes]
		truncated = true
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	patterns := ParsePatternsText(string(raw))
	st := "ok"
	if truncated {
		st = "truncated"
	}
	return FetchResult{
		Patterns:    patterns,
		Status:      st,
		ETag:        etag,
		ContentHash: hash,
		BytesRead:   len(raw),
	}
}

// JoinPatterns stores patterns as newline-separated text.
func JoinPatterns(patterns []string) string {
	if len(patterns) == 0 {
		return ""
	}
	return strings.Join(patterns, "\n")
}

// InSchedule reports whether now (in loc) falls in the optional window.
// daysCSV uses ISO weekdays 1=Mon .. 7=Sun. endMin is exclusive unless equal to 1440 (end of day).
func InSchedule(enabled bool, daysCSV string, startMin, endMin int, now time.Time, loc *time.Location) bool {
	if !enabled {
		return true
	}
	if loc == nil {
		loc = time.Local
	}
	t := now.In(loc)
	iso := int(t.Weekday())
	if iso == 0 {
		iso = 7
	}
	dayOK := false
	for _, p := range strings.Split(daysCSV, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		var d int
		if _, err := fmt.Sscanf(p, "%d", &d); err != nil {
			continue
		}
		if d == iso {
			dayOK = true
			break
		}
	}
	if !dayOK {
		return false
	}
	mins := t.Hour()*60 + t.Minute()
	if startMin < 0 {
		startMin = 0
	}
	if endMin <= 0 || endMin > 1440 {
		endMin = 1440
	}
	if startMin == endMin {
		return true // full day when equal
	}
	if startMin < endMin {
		return mins >= startMin && mins < endMin
	}
	// Overnight window (e.g. 22:00–06:00).
	return mins >= startMin || mins < endMin
}

// ExpandActivePatterns picks patterns for a list that is currently in schedule.
func ExpandActivePatterns(listType, patternsText, cachedPatterns string) []string {
	src := patternsText
	if listType == "dynamic" {
		src = cachedPatterns
	}
	return ParsePatternsText(src)
}
