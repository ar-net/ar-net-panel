package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
)

func TestSignedUpdateQueue(t *testing.T) {
	s, st := setup(t)
	ctx := context.Background()
	s.Cfg.AgentDistDir = t.TempDir()
	path := filepath.Join(s.Cfg.AgentDistDir, "ArNetAgent-0.4.3-win-x64.zip")
	if err := os.WriteFile(path, []byte("package"), 0600); err != nil {
		t.Fatal(err)
	}
	email, _ := createUser(t, st, "admin")
	u, err := st.UserByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := auth.NewTOTPSecret()
	encrypted, _ := s.Box.Seal([]byte(secret), []byte(u.ID))
	if _, err := st.DB.Exec(ctx, `UPDATE users SET must_change_password=false, totp_enabled=true, totp_secret_enc=$2 WHERE id=$1`, u.ID, encrypted); err != nil {
		t.Fatal(err)
	}
	token := auth.RandomToken(32)
	csrf := "csrf-" + u.ID
	if err := st.CreateSession(ctx, u.ID, auth.HashToken(token), csrf, netip.Addr{}, "test", time.Now().Add(time.Hour), true); err != nil {
		t.Fatal(err)
	}
	client := &tclient{t: t, h: s.PanelHandler(), ip: "127.0.0.1", cookies: map[string]string{"__Host-arnet_session": token}, csrf: csrf}
	clock := time.Now()
	s.now = func() time.Time { return clock }
	var id string
	if err := st.DB.QueryRow(ctx, `INSERT INTO agents (hostname, agent_version, status) VALUES ($1,'0.4.2','active') RETURNING id::text`, fmt.Sprintf("update-%d", time.Now().UnixNano())).Scan(&id); err != nil {
		t.Fatal(err)
	}
	request := func() (int, map[string]any) {
		clock = clock.Add(31 * time.Second)
		code, _ := auth.TOTPCode(secret, auth.TOTPStep(clock))
		return client.do("POST", "/api/v1/agents/"+id+"/update", map[string]any{"totp_code": code, "force": true}, nil)
	}
	if status, body := request(); status != 409 || errCode(body) != "manual_migration_required" {
		t.Fatalf("old agent: %d %v", status, body)
	}
	if _, err := st.DB.Exec(ctx, `UPDATE agents SET agent_version='0.4.3' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(s.Cfg.AgentDistDir, "ArNetAgent-0.4.2-win-x64.zip")
	if err := os.Rename(path, oldPath); err != nil {
		t.Fatal(err)
	}
	if status, body := request(); status != 409 || errCode(body) != "unsafe_package_version" {
		t.Fatalf("old package with force: %d %v", status, body)
	}
	if err := os.Rename(oldPath, path); err != nil {
		t.Fatal(err)
	}
	if status, body := request(); status != 409 || errCode(body) != "missing_package_signature" {
		t.Fatalf("missing signature: %d %v", status, body)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ecdsa.SignASN1(rand.Reader, key, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", der, 0600); err != nil {
		t.Fatal(err)
	}
	status, body := request()
	if status != 200 {
		t.Fatalf("signed update: %d %v", status, body)
	}
	var payload []byte
	if err := st.DB.QueryRow(ctx, `SELECT payload FROM commands WHERE id=$1`, body["command_id"]).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var queued map[string]any
	if err := json.Unmarshal(payload, &queued); err != nil {
		t.Fatal(err)
	}
	if queued["package_signature"] != base64.StdEncoding.EncodeToString(der) || queued["target_version"] != "0.4.3" {
		t.Fatalf("wrong update payload: %v", queued)
	}
}
