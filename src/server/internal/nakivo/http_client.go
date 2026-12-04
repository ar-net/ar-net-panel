package nakivo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// HTTPClient talks to Nakivo Director REST API.
// Endpoint paths follow the public Director API conventions; adjust after
// verifying against the installed Director version (see package doc).
type HTTPClient struct {
	BaseURL       string
	Username      string
	Password      string
	TLSFingerprint string // optional SHA-256 of leaf cert (lowercase hex)
	HTTP          *http.Client

	mu    sync.Mutex
	token string
}

// NewHTTP builds a client that pins TLS when fingerprint is set.
func NewHTTP(baseURL, username, password, fingerprint string) *HTTPClient {
	baseURL = strings.TrimRight(baseURL, "/")
	c := &HTTPClient{BaseURL: baseURL, Username: username, Password: password, TLSFingerprint: strings.ToLower(strings.TrimSpace(fingerprint))}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.TLSFingerprint != "" {
		tlsConf.InsecureSkipVerify = true
		tlsConf.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("nakivo: empty peer certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if !strings.EqualFold(hex.EncodeToString(sum[:]), c.TLSFingerprint) {
				return fmt.Errorf("nakivo: TLS fingerprint mismatch")
			}
			return nil
		}
	}
	c.HTTP = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}}
	return c
}

func (c *HTTPClient) Login(ctx context.Context) error {
	body, _ := json.Marshal(map[string]string{"username": c.Username, "password": c.Password})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/c/auth/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("nakivo login: HTTP %d: %s", resp.StatusCode, truncate(string(b), 200))
	}
	var out struct {
		Token string `json:"token"`
		SID   string `json:"sessionId"`
	}
	_ = json.Unmarshal(b, &out)
	tok := out.Token
	if tok == "" {
		tok = out.SID
	}
	if tok == "" {
		return fmt.Errorf("nakivo login: token missing in response")
	}
	c.mu.Lock()
	c.token = tok
	c.mu.Unlock()
	return nil
}

func (c *HTTPClient) authToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *HTTPClient) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if t := c.authToken(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
		req.Header.Set("X-Auth-Token", t)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("nakivo %s %s: HTTP %d: %s", method, path, resp.StatusCode, truncate(string(b), 200))
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

func (c *HTTPClient) ListJobs(ctx context.Context) ([]Job, error) {
	var raw struct {
		Jobs []struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			Type          string `json:"type"`
			LastRunAt     string `json:"lastRun"`
			LastSuccessAt string `json:"lastSuccess"`
			LastStatus    string `json:"state"`
		} `json:"jobs"`
		Data []struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			Type          string `json:"type"`
			LastRunAt     string `json:"lastRun"`
			LastSuccessAt string `json:"lastSuccess"`
			LastStatus    string `json:"state"`
		} `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/c/v1/jobs", nil, &raw); err != nil {
		return nil, err
	}
	src := raw.Jobs
	if len(src) == 0 {
		src = raw.Data
	}
	out := make([]Job, 0, len(src))
	for _, j := range src {
		job := Job{ID: j.ID, Name: j.Name, Type: j.Type, LastStatus: j.LastStatus}
		if t, err := parseTime(j.LastRunAt); err == nil {
			job.LastRunAt = &t
		}
		if t, err := parseTime(j.LastSuccessAt); err == nil {
			job.LastSuccessAt = &t
		}
		out = append(out, job)
	}
	return out, nil
}

func (c *HTTPClient) GetJob(ctx context.Context, id string) (Job, error) {
	jobs, err := c.ListJobs(ctx)
	if err != nil {
		return Job{}, err
	}
	for _, j := range jobs {
		if j.ID == id {
			return j, nil
		}
	}
	return Job{}, fmt.Errorf("nakivo: job %s not found", id)
}

func (c *HTTPClient) ListRecoveryPoints(ctx context.Context, jobID string) ([]RecoveryPoint, error) {
	var raw struct {
		Points []struct {
			ID        string `json:"id"`
			CreatedAt string `json:"date"`
		} `json:"recoveryPoints"`
	}
	path := "/c/v1/jobs/" + url.PathEscape(jobID) + "/recovery-points"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]RecoveryPoint, 0, len(raw.Points))
	for _, p := range raw.Points {
		rp := RecoveryPoint{ID: p.ID, JobID: jobID}
		if t, err := parseTime(p.CreatedAt); err == nil {
			rp.CreatedAt = t
		}
		out = append(out, rp)
	}
	return out, nil
}

func (c *HTTPClient) StartRestore(ctx context.Context, req RestoreRequest) (TaskRef, error) {
	var out struct {
		TaskID string `json:"taskId"`
		ID     string `json:"id"`
	}
	body := map[string]any{
		"jobId":           req.JobID,
		"recoveryPointId": req.RecoveryPointID,
		"target":          req.Target,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/c/v1/restore", body, &out); err != nil {
		return TaskRef{}, err
	}
	id := out.TaskID
	if id == "" {
		id = out.ID
	}
	if id == "" {
		return TaskRef{}, fmt.Errorf("nakivo: restore task id missing")
	}
	return TaskRef{ID: id}, nil
}

func (c *HTTPClient) GetTask(ctx context.Context, ref TaskRef) (TaskStatus, error) {
	var out struct {
		State   string `json:"state"`
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/c/v1/tasks/"+url.PathEscape(ref.ID), nil, &out); err != nil {
		return TaskStatus{}, err
	}
	st := out.State
	if st == "" {
		st = out.Status
	}
	return TaskStatus{State: st, Message: out.Message}, nil
}

func parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("bad time")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

var _ Client = (*HTTPClient)(nil)
