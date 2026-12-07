package remotedesk

import (
	"encoding/json"
	"sync"
)

// RelayRegistry tracks optional persistent agent dial-out WebSockets (Cloud Relay).
// Session traffic can also use per-session relay URLs; this registry is for push attach hints.
type RelayRegistry struct {
	mu   sync.Mutex
	live map[string]*relayLink
}

type relayLink struct {
	agentID string
	conn    *WSConn
}

// NewRelayRegistry creates an empty relay registry.
func NewRelayRegistry() *RelayRegistry {
	return &RelayRegistry{live: map[string]*relayLink{}}
}

// Register binds an agent's persistent relay WebSocket.
func (r *RelayRegistry) Register(agentID string, conn *WSConn) {
	if r == nil || agentID == "" || conn == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.live[agentID]; ok && old.conn != nil {
		_ = old.conn.Close()
	}
	r.live[agentID] = &relayLink{agentID: agentID, conn: conn}
}

// Unregister drops the link when the connection closes (ignore stale sockets).
func (r *RelayRegistry) Unregister(agentID string, conn *WSConn) {
	if r == nil || agentID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if link, ok := r.live[agentID]; ok && link.conn == conn {
		delete(r.live, agentID)
	}
}

// Online reports whether the agent currently has a persistent relay socket.
func (r *RelayRegistry) Online(agentID string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.live[agentID]
	return ok
}

// PushAttach notifies a persistent relay socket to open a remote session (best-effort).
func (r *RelayRegistry) PushAttach(agentID, sessionID, token string) bool {
	if r == nil || agentID == "" || sessionID == "" || token == "" {
		return false
	}
	r.mu.Lock()
	link := r.live[agentID]
	r.mu.Unlock()
	if link == nil || link.conn == nil {
		return false
	}
	b, _ := json.Marshal(map[string]any{
		"t":          "attach",
		"session_id": sessionID,
		"token":      token,
	})
	return link.conn.WriteText(b) == nil
}