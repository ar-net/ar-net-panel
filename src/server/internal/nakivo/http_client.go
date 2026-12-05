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
	"net/http/cookiejar"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HTTPClient talks to Nakivo Director via the official JSON-RPC endpoint POST /c/router
// (cookie session after AuthenticationManagement.login). See helpcenter.nakivo.com/api-reference.
type HTTPClient struct {
	BaseURL        string
	Username       string
	Password       string
	TLSFingerprint string // optional SHA-256 of leaf cert (lowercase hex)
	HTTP           *http.Client

	mu  sync.Mutex
	tid int64
}

// NewHTTP builds a client that pins TLS when fingerprint is set and stores session cookies.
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
	jar, _ := cookiejar.New(nil)
	c.HTTP = &http.Client{
		Timeout:   45 * time.Second,
		Jar:       jar,
		Transport: &http.Transport{TLSClientConfig: tlsConf},
	}
	return c
}

func (c *HTTPClient) nextTID() int {
	return int(atomic.AddInt64(&c.tid, 1))
}

type rpcRequest struct {
	Action string `json:"action"`
	Method string `json:"method"`
	Data   any    `json:"data"`
	Type   string `json:"type"`
	TID    int    `json:"tid"`
}

type rpcEnvelope struct {
	Message json.RawMessage `json:"message"`
	Where   json.RawMessage `json:"where"`
	Cause   json.RawMessage `json:"cause"`
	Data    json.RawMessage `json:"data"`
}

func (c *HTTPClient) rpc(ctx context.Context, action, method string, data any, out any) error {
	body, err := json.Marshal(rpcRequest{
		Action: action, Method: method, Data: data, Type: "rpc", TID: c.nextTID(),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/c/router", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("nakivo rpc %s.%s: HTTP %d: %s", action, method, resp.StatusCode, truncate(string(b), 200))
	}
	var env rpcEnvelope
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("nakivo rpc %s.%s: decode: %w", action, method, err)
	}
	if msg := rpcErrorText(env); msg != "" {
		return fmt.Errorf("nakivo rpc %s.%s: %s", action, method, msg)
	}
	if out == nil || len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("nakivo rpc %s.%s: data: %w", action, method, err)
	}
	return nil
}

func rpcErrorText(env rpcEnvelope) string {
	for _, raw := range []json.RawMessage{env.Message, env.Cause, env.Where} {
		if len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil && strings.TrimSpace(s) != "" {
			return s
		}
		return truncate(string(raw), 200)
	}
	return ""
}

func (c *HTTPClient) Login(ctx context.Context) error {
	// data: [username, password, remember_me]
	var data json.RawMessage
	if err := c.rpc(ctx, "AuthenticationManagement", "login",
		[]any{c.Username, c.Password, false}, &data); err != nil {
		return err
	}
	// Some Directors nest result under data.result
	var wrap struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(data, &wrap)
	if wrap.Result != "" && !strings.EqualFold(wrap.Result, "SUCCESS") && !strings.EqualFold(wrap.Result, "OK") {
		if wrap.Reason != "" {
			return fmt.Errorf("nakivo login: %s (%s)", wrap.Result, wrap.Reason)
		}
		return fmt.Errorf("nakivo login: %s", wrap.Result)
	}
	return nil
}

func (c *HTTPClient) ListJobs(ctx context.Context) ([]Job, error) {
	var group struct {
		Children []struct {
			ChildJobIDs []int `json:"childJobIds"`
		} `json:"children"`
	}
	// [[null], offset, collectAllChildJobs]
	if err := c.rpc(ctx, "JobSummaryManagement", "getGroupInfo", []any{[]any{nil}, 0, true}, &group); err != nil {
		return nil, err
	}
	idSet := map[int]struct{}{}
	var ids []int
	for _, ch := range group.Children {
		for _, id := range ch.ChildJobIDs {
			if _, ok := idSet[id]; ok {
				continue
			}
			idSet[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return []Job{}, nil
	}
	return c.getJobsByIDs(ctx, ids)
}

func (c *HTTPClient) getJobsByIDs(ctx context.Context, ids []int) ([]Job, error) {
	var info struct {
		Children []struct {
			ID         int    `json:"id"`
			VID        string `json:"vid"`
			Name       string `json:"name"`
			JobType    string `json:"jobType"`
			Status     string `json:"status"`
			LRState    string `json:"lrState"`
			LRDate     string `json:"lrDate"`
			LRFinish   string `json:"lrFinishDate"`
			HasLastRun bool   `json:"hasLastRun"`
		} `json:"children"`
	}
	if err := c.rpc(ctx, "JobSummaryManagement", "getJobInfo", []any{ids, 0, nil}, &info); err != nil {
		return nil, err
	}
	out := make([]Job, 0, len(info.Children))
	for _, j := range info.Children {
		id := strconv.Itoa(j.ID)
		if j.VID != "" {
			id = j.VID
		}
		job := Job{
			ID:         id,
			Name:       j.Name,
			Type:       j.JobType,
			LastStatus: firstNonEmpty(j.LRState, j.Status),
		}
		if t, err := parseTime(j.LRDate); err == nil {
			job.LastRunAt = &t
		}
		if strings.EqualFold(j.LRState, "OK") || strings.EqualFold(j.LRState, "SUCCEEDED") {
			if t, err := parseTime(firstNonEmpty(j.LRFinish, j.LRDate)); err == nil {
				job.LastSuccessAt = &t
			}
		}
		out = append(out, job)
	}
	return out, nil
}

func (c *HTTPClient) GetJob(ctx context.Context, id string) (Job, error) {
	if n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(id), "JOB-")); err == nil {
		jobs, err := c.getJobsByIDs(ctx, []int{n})
		if err != nil {
			return Job{}, err
		}
		if len(jobs) > 0 {
			return jobs[0], nil
		}
	}
	jobs, err := c.ListJobs(ctx)
	if err != nil {
		return Job{}, err
	}
	for _, j := range jobs {
		if j.ID == id || strings.EqualFold(j.ID, id) {
			return j, nil
		}
	}
	return Job{}, fmt.Errorf("nakivo: job %s not found", id)
}

func (c *HTTPClient) ListRecoveryPoints(ctx context.Context, jobID string) ([]RecoveryPoint, error) {
	vids, err := c.sourceVidsForJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var out []RecoveryPoint
	for _, vid := range vids {
		var raw json.RawMessage
		if err := c.rpc(ctx, "JobManagement", "getSavepoints", []any{vid, nil}, &raw); err != nil {
			continue
		}
		points := parseSavepoints(raw, jobID)
		for _, p := range points {
			key := p.ID
			if key == "" {
				continue
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		// Fallback: list all savepoints and return (operator can pick); still better than fake REST 404.
		var all json.RawMessage
		if err := c.rpc(ctx, "JobSummaryManagement", "listSavepoints",
			[]any{map[string]any{"includeExpiredSavepoints": false}}, &all); err == nil {
			out = parseListSavepoints(all, jobID)
		}
	}
	return out, nil
}

func (c *HTTPClient) sourceVidsForJob(ctx context.Context, jobID string) ([]string, error) {
	n, err := parseJobNumericID(jobID)
	if err != nil {
		return nil, err
	}
	var info struct {
		Children []struct {
			Objects []struct {
				SourceVID string `json:"sourceVid"`
				TargetVID string `json:"targetVid"`
			} `json:"objects"`
		} `json:"children"`
	}
	if err := c.rpc(ctx, "JobSummaryManagement", "getJobInfo", []any{[]int{n}, 0, nil}, &info); err != nil {
		return nil, err
	}
	var vids []string
	seen := map[string]struct{}{}
	for _, ch := range info.Children {
		for _, o := range ch.Objects {
			for _, v := range []string{o.SourceVID, o.TargetVID} {
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				if _, ok := seen[v]; ok {
					continue
				}
				seen[v] = struct{}{}
				vids = append(vids, v)
			}
		}
	}
	return vids, nil
}

func parseSavepoints(raw json.RawMessage, jobID string) []RecoveryPoint {
	// Response may be array or {savepoints:[...]} / {data:[...]}
	var arr []map[string]any
	if json.Unmarshal(raw, &arr) != nil {
		var wrap map[string]any
		if json.Unmarshal(raw, &wrap) == nil {
			for _, key := range []string{"savepoints", "data", "children"} {
				if v, ok := wrap[key]; ok {
					b, _ := json.Marshal(v)
					_ = json.Unmarshal(b, &arr)
					break
				}
			}
		}
	}
	out := make([]RecoveryPoint, 0, len(arr))
	for _, m := range arr {
		id := stringifyID(m["uuid"])
		if id == "" {
			id = stringifyID(m["vid"])
		}
		if id == "" {
			id = stringifyID(m["id"])
		}
		if id == "" {
			continue
		}
		rp := RecoveryPoint{ID: id, JobID: jobID}
		if t, err := parseTime(stringifyID(m["added"])); err == nil {
			rp.CreatedAt = t
		}
		out = append(out, rp)
	}
	return out
}

func parseListSavepoints(raw json.RawMessage, jobID string) []RecoveryPoint {
	var wrap struct {
		BackupRepositories []struct {
			BackupObjects []struct {
				VID        string `json:"vid"`
				Name       string `json:"name"`
				Savepoints []struct {
					ID    any    `json:"id"`
					VID   string `json:"vid"`
					UUID  string `json:"uuid"`
					Added string `json:"added"`
				} `json:"savepoints"`
			} `json:"backupObjects"`
		} `json:"backupRepositories"`
	}
	if json.Unmarshal(raw, &wrap) != nil {
		return parseSavepoints(raw, jobID)
	}
	var out []RecoveryPoint
	for _, repo := range wrap.BackupRepositories {
		for _, obj := range repo.BackupObjects {
			for _, sp := range obj.Savepoints {
				id := firstNonEmpty(sp.UUID, sp.VID, stringifyID(sp.ID))
				if id == "" {
					continue
				}
				rp := RecoveryPoint{ID: id, JobID: jobID}
				if t, err := parseTime(sp.Added); err == nil {
					rp.CreatedAt = t
				}
				out = append(out, rp)
			}
		}
	}
	return out
}

func (c *HTTPClient) StartRestore(ctx context.Context, req RestoreRequest) (TaskRef, error) {
	// Preferred: run an existing recovery / flash-boot job id from target.
	runID := 0
	if req.Target != nil {
		runID = anyToInt(req.Target["recovery_job_id"])
		if runID == 0 {
			runID = anyToInt(req.Target["nakivo_job_id"])
		}
		if runID == 0 {
			runID = anyToInt(req.Target["job_id"])
		}
	}
	if runID == 0 {
		if n, err := parseJobNumericID(req.JobID); err == nil {
			// Only auto-run when the job itself is a recovery-type job.
			job, err := c.GetJob(ctx, req.JobID)
			if err == nil && isRecoveryJobType(job.Type) {
				runID = n
			}
		}
	}
	if runID == 0 {
		return TaskRef{}, fmt.Errorf("nakivo: StartRestore wymaga recovery_job_id w target (JobManagement.run); utwórz job RECOVERY_* / FLASH_BOOT w Directorze")
	}
	var data json.RawMessage
	if err := c.rpc(ctx, "JobManagement", "run",
		[]any{map[string]any{"jobIds": []int{runID}, "runType": "ALL"}}, &data); err != nil {
		return TaskRef{}, err
	}
	return TaskRef{ID: strconv.Itoa(runID)}, nil
}

func (c *HTTPClient) GetTask(ctx context.Context, ref TaskRef) (TaskStatus, error) {
	n, err := parseJobNumericID(ref.ID)
	if err != nil {
		return TaskStatus{State: "unknown", Message: err.Error()}, nil
	}
	jobs, err := c.getJobsByIDs(ctx, []int{n})
	if err != nil {
		return TaskStatus{}, err
	}
	if len(jobs) == 0 {
		return TaskStatus{State: "unknown", Message: "job not found"}, nil
	}
	st := jobs[0].LastStatus
	state := "running"
	switch strings.ToUpper(st) {
	case "OK", "SUCCEEDED", "GREEN", "SUCCESS":
		state = "succeeded"
	case "FAILED", "ERROR", "RED":
		state = "failed"
	case "STOPPED", "CANCELLED":
		state = "stopped"
	case "RUNNING":
		state = "running"
	}
	return TaskStatus{State: state, Message: st}, nil
}

func parseJobNumericID(id string) (int, error) {
	id = strings.TrimSpace(id)
	if n, err := strconv.Atoi(id); err == nil {
		return n, nil
	}
	upper := strings.ToUpper(id)
	if strings.HasPrefix(upper, "JOB-") {
		return strconv.Atoi(id[4:])
	}
	return 0, fmt.Errorf("nakivo: invalid job id %q", id)
}

func isRecoveryJobType(t string) bool {
	u := strings.ToUpper(t)
	return strings.Contains(u, "RECOVERY") || strings.Contains(u, "FLASH_BOOT") || strings.Contains(u, "FAILOVER")
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func stringifyID(v any) string {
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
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
