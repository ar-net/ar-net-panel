package agentapi

import (
	"encoding/json"
	"net/http"

	"github.com/ar-net/ar-net-panel/server/internal/remotedesk"
)

// handleRelaySessionWS is the Cloud Relay dial-out socket for one remote session (same wire format as /remote/{id}/ws).
func (h *Handler) handleRelaySessionWS(w http.ResponseWriter, r *http.Request) {
	h.serveAgentRemoteWS(w, r, true)
}

// handleRelayPersistent accepts a long-lived agent→panel relay WebSocket (mTLS). The panel can push
// attach messages when a remote session is queued for this agent.
func (h *Handler) handleRelayPersistent(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	if a == nil {
		writeErr(w, 401, "unauthorized", "agent required")
		return
	}
	if !h.RelayEnabled || h.Relay == nil {
		writeErr(w, 503, "relay_unavailable", "Cloud Relay is not enabled on this server")
		return
	}
	conn, err := remotedesk.UpgradeWebSocket(w, r)
	if err != nil {
		writeErr(w, 400, "bad_upgrade", "WebSocket upgrade required")
		return
	}
	h.Relay.Register(a.ID, conn)
	defer h.Relay.Unregister(a.ID, conn)
	defer conn.Close()

	_ = conn.WriteText(mustRelayJSON(map[string]any{
		"t":     "hello",
		"relay": true,
		"agent": a.ID,
	}))

	for {
		op, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		switch op {
		case 0x8:
			return
		case 0x9:
			_ = conn.WritePong(payload)
		case 0x1:
			var m struct {
				T string `json:"t"`
			}
			if json.Unmarshal(payload, &m) != nil {
				continue
			}
			switch m.T {
			case "ping":
				_ = conn.WriteText([]byte(`{"t":"pong"}`))
			}
		}
	}
}

func mustRelayJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (h *Handler) setAgentBehindNAT(agentID string, behind bool) {
	h.natMu.Lock()
	defer h.natMu.Unlock()
	if h.behindNAT == nil {
		h.behindNAT = map[string]bool{}
	}
	h.behindNAT[agentID] = behind
}

// AgentReportedBehindNAT is true when the agent last heartbeat set behind_nat.
func (h *Handler) AgentReportedBehindNAT(agentID string) bool {
	h.natMu.RLock()
	defer h.natMu.RUnlock()
	return h.behindNAT[agentID]
}