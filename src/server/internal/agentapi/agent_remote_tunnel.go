package agentapi

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/remotedesk"
)

// runAgentRemoteTunnel bridges one agent WebSocket to the in-memory remotedesk hub (frames up, input down).
// Used for /agent/v1/remote/{id}/ws and Cloud Relay dial-out /agent/v1/relay/session/{id}.
func (h *Handler) runAgentRemoteTunnel(ctx context.Context, live *remotedesk.Live, sessionID string, conn *remotedesk.WSConn, viaRelay bool) {
	if viaRelay {
		live.SetViaRelay(true)
	}
	live.TouchAgent()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go h.agentTunnelDownlink(ctx, live, sessionID, conn, cancel)

	var lastDB time.Time
	for ctx.Err() == nil {
		op, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		switch op {
		case 0x2:
			if len(payload) < 5+100 || payload[0] != 'F' {
				continue
			}
			fw := int(binary.BigEndian.Uint16(payload[1:3]))
			fh := int(binary.BigEndian.Uint16(payload[3:5]))
			live.SetFrame(payload[5:], fw, fh)
			if time.Since(lastDB) > time.Second {
				lastDB = time.Now()
				dbCtx, dbCancel := context.WithTimeout(ctx, 3*time.Second)
				_, _ = h.DB.Exec(dbCtx, `UPDATE remote_sessions SET last_frame_at=now(), width=CASE WHEN $2>0 THEN $2 ELSE width END, height=CASE WHEN $3>0 THEN $3 ELSE height END, status='active' WHERE id=$1::uuid`, sessionID, fw, fh)
				dbCancel()
			}
		case 0x1:
			var m struct {
				T             string `json:"t"`
				Desktop       string `json:"desktop"`
				SecureDesktop bool   `json:"secure_desktop"`
				Phase         string `json:"phase"`
			}
			if json.Unmarshal(payload, &m) == nil && m.T == "state" {
				live.SetHelperState(m.Desktop, "", m.SecureDesktop, m.Phase)
			}
		case 0x8:
			return
		case 0x9:
			_ = conn.WritePong(payload)
		}
	}
}

func (h *Handler) agentTunnelDownlink(ctx context.Context, live *remotedesk.Live, sessionID string, conn *remotedesk.WSConn, cancel context.CancelFunc) {
	defer cancel()
	defer func() { _ = conn.Close() }()
	var after int64
	lastDBCheck := time.Now()
	for ctx.Err() == nil {
		evs := live.WaitEvents(ctx, after, 10*time.Second)
		if ctx.Err() != nil {
			return
		}
		if !live.IsEnded() && time.Since(lastDBCheck) > 5*time.Second {
			lastDBCheck = time.Now()
			var status string
			_ = h.DB.QueryRow(ctx, `SELECT status FROM remote_sessions WHERE id=$1::uuid`, sessionID).Scan(&status)
			if status == "ended" || status == "expired" || status == "failed" {
				live.MarkEnded()
			}
		}
		if live.IsEnded() {
			_ = conn.WriteText([]byte(`{"t":"end"}`))
			_ = conn.WriteClose()
			return
		}
		if len(evs) > 0 {
			after = evs[len(evs)-1].Seq
			b, _ := json.Marshal(map[string]any{"t": "input", "events": evs})
			if conn.WriteText(b) != nil {
				return
			}
		} else if conn.WritePing(nil) != nil {
			return
		}
	}
}

func (h *Handler) serveAgentRemoteWS(w http.ResponseWriter, r *http.Request, viaRelay bool) {
	live, id, err := h.remoteAuth(r)
	if err != nil {
		h.writeRemoteErr(w, err)
		return
	}
	if live.IsEnded() {
		h.writeRemoteErr(w, errRemote("ended", "session ended"))
		return
	}
	conn, err := remotedesk.UpgradeWebSocket(w, r)
	if err != nil {
		writeErr(w, 400, "bad_upgrade", "WebSocket upgrade required")
		return
	}
	defer conn.Close()
	h.runAgentRemoteTunnel(r.Context(), live, id, conn, viaRelay)
}