package api

// Agent API (F2) end-to-end over real mTLS against PostgreSQL.
// Run: ARNET_TEST_DSN=... ARNET_TEST_MIGRATE_DSN=... go test ./internal/api/ -run Agent
import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentapi"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
	"github.com/ar-net/ar-net-panel/server/internal/pki"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

type agentClient struct {
	t    *testing.T
	base string
	c    *http.Client
}

func (a *agentClient) do(method, path string, body any, gz bool) (int, map[string]any) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		if gz {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(b)
			_ = zw.Close()
			b = buf.Bytes()
		}
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := a.c.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "WIN-TEST"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func clientFor(srv *httptest.Server, ca *pki.CA, certPEM string, key *ecdsa.PrivateKey) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if certPEM != "" {
		kb, _ := x509.MarshalECPrivateKey(key)
		cert, err := tls.X509KeyPair([]byte(certPEM), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
		if err != nil {
			panic(err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func mkToken(t *testing.T, st *store.Store, ttl time.Duration) string {
	tok := "arnet-enr-" + auth.RandomToken(24)
	if _, err := st.DB.Exec(context.Background(), `INSERT INTO enrollment_tokens (tenant_id, token_hash, description, expires_at) VALUES ((SELECT id FROM tenants WHERE slug='default'),$1,'e2e',$2)`,
		auth.HashToken(tok), time.Now().Add(ttl)); err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAgentF2(t *testing.T) {
	s, st := setup(t)
	ctx := context.Background()
	caPEM, caKey, err := pki.GenerateCA("Ar-Net Agent CA (e2e)", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.Load(caPEM, caKey)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCA(ca)

	srv := httptest.NewUnstartedServer(s.AgentHandler())
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	anon := &agentClient{t, srv.URL, clientFor(srv, ca, "", nil)}
	tok := mkToken(t, st, time.Hour)
	key, csr := newCSR(t)
	guid := fmt.Sprintf("guid-%d", time.Now().UnixNano())
	enroll := map[string]any{"enrollment_token": tok, "csr_pem": csr, "hostname": "WIN-E2E-01", "machine_guid": guid, "os_version": "Windows Server 2022 (10.0.20348)", "agent_version": "0.2.0"}

	// no cert => heartbeat rejected
	if code, out := anon.do("POST", "/agent/v1/heartbeat", map[string]any{}, false); code != 401 || errCode(out) != "client_cert_required" {
		t.Fatalf("heartbeat w/o cert => %d %v", code, out)
	}
	// bad token
	bad := map[string]any{}
	for k, v := range enroll {
		bad[k] = v
	}
	bad["enrollment_token"] = "arnet-enr-nope"
	if code, _ := anon.do("POST", "/agent/v1/enroll", bad, false); code != 401 {
		t.Fatalf("bad token => %d", code)
	}
	// enroll
	code, out := anon.do("POST", "/agent/v1/enroll", enroll, false)
	if code != 201 {
		t.Fatalf("enroll => %d %v", code, out)
	}
	agentID := out["agent_id"].(string)
	certPEM := out["cert_pem"].(string)
	if out["ca_chain_pem"].(string) != string(ca.CertPEM) {
		t.Fatal("ca chain")
	}
	// token is one-time
	_, csr2 := newCSR(t)
	enroll2 := map[string]any{}
	for k, v := range enroll {
		enroll2[k] = v
	}
	enroll2["csr_pem"] = csr2
	if code, _ := anon.do("POST", "/agent/v1/enroll", enroll2, false); code != 401 {
		t.Fatalf("token reuse => %d", code)
	}

	ag := &agentClient{t, srv.URL, clientFor(srv, ca, certPEM, key)}
	code, out = ag.do("POST", "/agent/v1/heartbeat", map[string]any{"agent_version": "0.2.0", "uptime_sec": 1234, "modules_status": map[string]string{"heartbeat": "ok"}}, false)
	if code != 200 || out["status"] != "active" || out["agent_id"] != agentID {
		t.Fatalf("heartbeat => %d %v", code, out)
	}
	if code, out := ag.do("POST", "/agent/v1/inventory", map[string]any{"data": map[string]any{"hostname": "WIN-E2E-01", "os_version": "Windows Server 2022 Standard", "agent_version": "0.2.0", "cpu_count": 4, "memory_mb": 8192}}, false); code != 200 {
		t.Fatalf("inventory => %d %v", code, out)
	}
	list, err := st.ListAgents(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range list {
		if a.ID == agentID {
			found = a.Online && a.Status == "active" && a.OS == "Windows Server 2022 Standard" && a.LastIP == "127.0.0.1"
		}
	}
	if !found {
		t.Fatalf("agent not online in panel list: %+v", list)
	}
	d, err := st.GetAgentDetail(ctx, agentID)
	if err != nil || d.Inventory["memory_mb"] == nil || len(d.Certs) != 1 {
		t.Fatalf("detail %v %+v", err, d)
	}

	// commands: empty, then one queued
	if code, out := ag.do("GET", "/agent/v1/commands", nil, false); code != 200 || len(out["commands"].([]any)) != 0 {
		t.Fatalf("commands => %d %v", code, out)
	}
	var oldUpdateID string
	if err := st.DB.QueryRow(ctx, `INSERT INTO commands (agent_id, type, nonce, expires_at) VALUES ($1,'self_update',$2, now()+interval '1 hour') RETURNING id::text`, agentID, auth.RandomToken(16)).Scan(&oldUpdateID); err != nil {
		t.Fatal(err)
	}
	if code, out := ag.do("GET", "/agent/v1/commands", nil, false); code != 200 || len(out["commands"].([]any)) != 0 {
		t.Fatalf("old agent received update => %d %v", code, out)
	}
	var updateStatus string
	if err := st.DB.QueryRow(ctx, `SELECT status::text FROM commands WHERE id=$1`, oldUpdateID).Scan(&updateStatus); err != nil || updateStatus != "cancelled" {
		t.Fatalf("queued update status %q: %v", updateStatus, err)
	}
	var cmdID string
	if err := st.DB.QueryRow(ctx, `INSERT INTO commands (agent_id, type, nonce, expires_at) VALUES ($1,'collect_inventory',$2, now()+interval '1 hour') RETURNING id::text`, agentID, auth.RandomToken(16)).Scan(&cmdID); err != nil {
		t.Fatal(err)
	}
	code, out = ag.do("GET", "/agent/v1/commands", nil, false)
	if code != 200 || len(out["commands"].([]any)) != 1 {
		t.Fatalf("commands => %d %v", code, out)
	}
	if code, _ := ag.do("POST", "/agent/v1/commands/"+cmdID+"/ack", map[string]any{}, false); code != 200 {
		t.Fatal("ack")
	}
	if code, _ := ag.do("POST", "/agent/v1/commands/"+cmdID+"/result", map[string]any{"status": "succeeded", "exit_code": 0, "log_tail": "ok"}, false); code != 200 {
		t.Fatal("result")
	}
	if code, _ := ag.do("POST", "/agent/v1/commands/"+cmdID+"/result", map[string]any{"status": "succeeded"}, false); code != 409 {
		t.Fatal("double result must be 409")
	}

	// telemetry (gzip) + idempotency
	tel := map[string]any{"batch_id": "batch-" + auth.RandomToken(8), "security_events": []map[string]any{
		{"event_id": 4625, "time_created": time.Now().UTC().Format(time.RFC3339), "account": "CONTOSO\\jan", "source_ip": "198.51.100.7", "logon_type": 3, "severity": "medium"},
		{"event_id": 0, "time_created": time.Now().UTC().Format(time.RFC3339)},
	}, "patches": []map[string]any{{"kb": "KB5034439", "title": "2024-01 Security Update", "installed": false}}}
	code, out = ag.do("POST", "/agent/v1/telemetry", tel, true)
	if code != 200 || out["duplicate"] != false {
		t.Fatalf("telemetry => %d %v", code, out)
	}
	if acc := out["accepted"].(map[string]any); acc["security_events"].(float64) != 1 || acc["skipped"].(float64) != 1 || acc["patches"].(float64) != 1 {
		t.Fatalf("accepted %v", acc)
	}
	if code, out := ag.do("POST", "/agent/v1/telemetry", tel, true); code != 200 || out["duplicate"] != true {
		t.Fatalf("dup telemetry => %d %v", code, out)
	}
	if code, _ := ag.do("GET", "/agent/v1/update-check", nil, false); code != 204 {
		t.Fatal("update-check stub")
	}

	// renew: new cert works, old still works until expiry
	key3, csr3 := newCSR(t)
	code, out = ag.do("POST", "/agent/v1/renew", map[string]any{"csr_pem": csr3}, false)
	if code != 200 {
		t.Fatalf("renew => %d %v", code, out)
	}
	ag3 := &agentClient{t, srv.URL, clientFor(srv, ca, out["cert_pem"].(string), key3)}
	if code, _ := ag3.do("POST", "/agent/v1/heartbeat", map[string]any{"agent_version": "0.2.0"}, false); code != 200 {
		t.Fatal("renewed cert heartbeat")
	}

	// cert from a foreign CA is rejected in the TLS handshake
	otherPEM, otherKey, _ := pki.GenerateCA("rogue", time.Hour)
	other, _ := pki.Load(otherPEM, otherKey)
	kr, csrR := newCSR(t)
	pc, _ := pki.ParseCSR([]byte(csrR))
	rogue, _ := other.SignAgentCSR(pc, agentID, time.Hour)
	// (Go clients do not even offer a cert whose issuer is not in the server's CA list;
	// either the handshake fails or the request arrives without a cert => 401.)
	if resp, err := clientFor(srv, ca, string(rogue.CertPEM), kr).Post(srv.URL+"/agent/v1/heartbeat", "application/json", bytes.NewReader([]byte("{}"))); err == nil {
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("rogue CA cert => %d", resp.StatusCode)
		}
	}

	// header spoofing from an untrusted peer is ignored; from trusted proxy accepted
	fp := pki.Fingerprint(mustDER(t, certPEM))
	spoof := &tclient{t: t, h: s.AgentHandler(), ip: "127.0.0.1", cookies: map[string]string{}}
	if code, _ := spoof.do("POST", "/agent/v1/heartbeat", map[string]any{}, map[string]string{agentapi.HeaderFingerprint: fp}); code != 401 {
		t.Fatalf("spoofed header => %d", code)
	}
	s.Agents.Trusted = ipallow.NewMatcher([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	if code, out := spoof.do("POST", "/agent/v1/heartbeat", map[string]any{}, map[string]string{agentapi.HeaderFingerprint: fp, "X-Real-IP": "127.0.0.2"}); code != 200 {
		t.Fatalf("trusted proxy header => %d %v", code, out)
	}
	s.Agents.Trusted = s.trusted

	// offline sweep + recovery
	if _, err := st.DB.Exec(ctx, `UPDATE agents SET last_heartbeat_at=now()-interval '10 minutes' WHERE id=$1`, agentID); err != nil {
		t.Fatal(err)
	}
	if n, err := agentapi.SweepOffline(ctx, st.DB); err != nil || n < 1 {
		t.Fatalf("sweep %d %v", n, err)
	}
	var status string
	var openAlerts int
	_ = st.DB.QueryRow(ctx, `SELECT status::text, (SELECT count(*) FROM alerts WHERE agent_id=$1 AND kind='agent_offline' AND status<>'closed') FROM agents WHERE id=$1`, agentID).Scan(&status, &openAlerts)
	if status != "offline" || openAlerts != 1 {
		t.Fatalf("offline: %s alerts=%d", status, openAlerts)
	}
	if code, _ := ag.do("POST", "/agent/v1/heartbeat", map[string]any{}, false); code != 200 {
		t.Fatal("heartbeat after offline")
	}
	_ = st.DB.QueryRow(ctx, `SELECT status::text, (SELECT count(*) FROM alerts WHERE agent_id=$1 AND kind='agent_offline' AND status<>'closed') FROM agents WHERE id=$1`, agentID).Scan(&status, &openAlerts)
	if status != "active" || openAlerts != 0 {
		t.Fatalf("recovery: %s alerts=%d", status, openAlerts)
	}

	// revoke (panel) => next request rejected immediately (< 60 s requirement)
	if err := pgx.BeginFunc(ctx, st.DB, func(tx pgx.Tx) error { _, err := store.RevokeAgentTx(ctx, tx, agentID, "e2e"); return err }); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for _, c := range []*agentClient{ag, ag3} {
		if code, out := c.do("POST", "/agent/v1/heartbeat", map[string]any{}, false); code != 403 || errCode(out) != "agent_revoked" {
			t.Fatalf("revoked => %d %v", code, out)
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("revoke not immediate")
	}

	// re-enrollment of the same machine retires the previous record
	tok2 := mkToken(t, st, time.Hour)
	enroll2["enrollment_token"] = tok2
	if code, out := anon.do("POST", "/agent/v1/enroll", enroll2, false); code != 201 || out["agent_id"] == agentID {
		t.Fatalf("re-enroll => %d %v", code, out)
	}
	// expired token
	tok3 := mkToken(t, st, -time.Minute)
	enroll2["enrollment_token"] = tok3
	if code, _ := anon.do("POST", "/agent/v1/enroll", enroll2, false); code != 401 {
		t.Fatal("expired token must be rejected")
	}
}

func mustDER(t *testing.T, p string) []byte {
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatal("pem")
	}
	return b.Bytes
}
