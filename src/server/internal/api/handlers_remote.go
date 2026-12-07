package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/remotedesk"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleRemoteStart(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode       string `json:"totp_code"`
		ViewOnly       bool   `json:"view_only"`
		RequireConsent bool   `json:"require_consent"`
		BlockInput     bool   `json:"block_input"`
		MonitorIndex   int    `json:"monitor_index"`
		MultiAdmin     bool   `json:"multi_admin"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if s.Remote == nil {
		writeErr(w, 503, "unavailable", "Moduł pulpitu zdalnego niedostępny.")
		return
	}
	var host, status string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT hostname, status::text FROM agents WHERE id=$1::uuid`, agentID).Scan(&host, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status == "revoked" {
		writeErr(w, 409, "revoked", "Agent jest odwołany.")
		return
	}
	useRelay, relayReason := s.agentPreferRelay(r.Context(), agentID)
	plain, hash, err := remotedesk.NewToken()
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	expires := time.Now().Add(30 * time.Minute)
	uid := current(r).User.ID
	var sessionID, cmdID string
	monitorIdx := req.MonitorIndex
	if monitorIdx < 0 {
		monitorIdx = 0
	}
	if monitorIdx > 15 {
		monitorIdx = 15
	}
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		// End previous active sessions unless multi-admin join (second viewer keeps stream).
		if !req.MultiAdmin {
			_, _ = tx.Exec(r.Context(), `UPDATE remote_sessions SET status='ended', ended_at=now()
				WHERE agent_id=$1::uuid AND status IN ('pending','active')`, agentID)
		}
		blockInput := req.BlockInput && !req.ViewOnly
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO remote_sessions (agent_id, started_by, view_only, block_input, monitor_index, multi_admin, status, token_hash, expires_at)
			VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6,'pending',$7,$8) RETURNING id::text`,
			agentID, uid, req.ViewOnly, blockInput, monitorIdx, req.MultiAdmin, hash, expires).Scan(&sessionID); err != nil {
			return audit.Entry{}, err
		}
		payload := map[string]any{
			"session_id":      sessionID,
			"token":           plain,
			"view_only":       req.ViewOnly,
			"block_input":     blockInput,
			"monitor_index":   monitorIdx,
			"require_consent": req.RequireConsent, // agent ≥ 0.10.16: show consent dialog to logged-on user
			"fps":             12,
			"quality":         72,
			"max_width":       1920,
		}
		if useRelay {
			payload["use_relay"] = true
			payload["relay_ws_path"] = "agent/v1/relay/session/" + sessionID
		}
		var err error
		cmdID, err = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "remote_desktop", payload, 35*time.Minute, &uid, &uid)
		if err != nil {
			return audit.Entry{}, err
		}
		_, _ = tx.Exec(r.Context(), `UPDATE remote_sessions SET command_id=$2::uuid WHERE id=$1::uuid`, sessionID, cmdID)
		return audit.Entry{Action: "remote.start", ObjectType: "remote_session", ObjectID: sessionID,
			Details: map[string]any{"agent_id": agentID, "hostname": host, "view_only": req.ViewOnly,
				"block_input": blockInput, "command_id": cmdID}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	blockInput := req.BlockInput && !req.ViewOnly
	live := &remotedesk.Live{
		SessionID: sessionID, AgentID: agentID, ViewOnly: req.ViewOnly, BlockInput: blockInput,
		MonitorIndex: monitorIdx, TokenHash: hash,
		StreamPhase: remotedesk.PhaseConnecting, ViaRelay: useRelay,
	}
	s.Remote.Put(live)
	if useRelay && s.Agents != nil && s.Agents.Relay != nil {
		s.Agents.Relay.PushAttach(agentID, sessionID, plain)
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "session_id": sessionID, "hostname": host, "view_only": req.ViewOnly,
		"block_input": blockInput, "monitor_index": monitorIdx, "multi_admin": req.MultiAdmin,
		"expires_at": expires, "command_id": cmdID,
		"ws_path":    "/api/v1/remote/" + sessionID + "/ws",
		"use_relay":  useRelay,
		"via_relay":  useRelay,
		"relay_reason": relayReason,
		"note":       "Agent połączy się w następnym cyklu (~5 s jeśli online). Podgląd w oknie pulpitu.",
	})
}

func (s *Server) handleRemoteStop(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	// Ending a live session only needs an authenticated panel session (no TOTP step).
	if current(r) == nil {
		writeErr(w, 401, "unauthorized", "Wymagane zalogowanie.")
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `UPDATE remote_sessions SET status='ended', ended_at=now()
			WHERE id=$1::uuid AND status IN ('pending','active')`, id)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{409, "bad_state", "Sesja nie jest aktywna."}
		}
		// Avoid agent hello→404 after the operator cancels while still waiting.
		_, _ = tx.Exec(r.Context(), `UPDATE commands SET status='cancelled', finished_at=now()
			WHERE id = (SELECT command_id FROM remote_sessions WHERE id=$1::uuid)
			  AND type='remote_desktop' AND status IN ('queued','delivered')`, id)
		return audit.Entry{Action: "remote.stop", ObjectType: "remote_session", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if s.Remote != nil {
		s.Remote.End(id)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleRemoteStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	var agentID, status, errMsg string
	var viewOnly, blockInput bool
	var w0, h0 int
	var expires, created time.Time
	var lastFrame *time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, view_only, COALESCE(block_input,false), status, width, height, error, created_at, expires_at, last_frame_at
		FROM remote_sessions WHERE id=$1::uuid`, id).
		Scan(&agentID, &viewOnly, &blockInput, &status, &w0, &h0, &errMsg, &created, &expires, &lastFrame)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	out := map[string]any{
		"session_id": id, "agent_id": agentID, "status": status, "view_only": viewOnly,
		"block_input": blockInput,
		"width": w0, "height": h0, "error": errMsg, "created_at": created, "expires_at": expires,
		"last_frame_at": lastFrame, "frame_seq": int64(0), "agent_connected": false,
		"stream_phase": remotedesk.PhaseConnecting, "helper_state": "", "desktop": "",
		"secure_desktop": false, "last_frame_age_ms": int64(-1), "bytes_uploaded": int64(0),
		"stall_count": 0, "ws_path": "/api/v1/remote/" + id + "/ws",
		"via_relay": false, "use_relay": false,
	}
	if s.Remote != nil {
		if live := s.Remote.Get(id); live != nil {
			snap := live.StatusSnapshot()
			for k, v := range snap {
				out[k] = v
			}
			if w1, ok := snap["width"].(int); ok && w1 > 0 {
				out["width"] = w1
			}
			if h1, ok := snap["height"].(int); ok && h1 > 0 {
				out["height"] = h1
			}
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleRemoteFrame(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || s.Remote == nil {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	live := s.Remote.Get(id)
	if live == nil {
		writeErr(w, 404, "not_found", "Sesja wygasła lub nieaktywna.")
		return
	}
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait_ms"))
	if wait < 0 {
		wait = 0
	}
	if wait > 5000 {
		wait = 5000
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	jpeg, seq, width, height, ended := live.WaitFrame(since, time.Duration(wait)*time.Millisecond)
	if ended {
		writeErr(w, 410, "ended", "Sesja zakończona.")
		return
	}
	if len(jpeg) > 0 && seq > since {
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("X-Frame-Seq", strconv.FormatInt(seq, 10))
		w.Header().Set("X-Frame-Width", strconv.Itoa(width))
		w.Header().Set("X-Frame-Height", strconv.Itoa(height))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(200)
		_, _ = w.Write(jpeg)
		return
	}
	w.Header().Set("X-Frame-Seq", strconv.FormatInt(seq, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(204)
}

func (s *Server) handleRemoteInput(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || s.Remote == nil {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	live := s.Remote.Get(id)
	if live == nil {
		writeErr(w, 404, "not_found", "Sesja wygasła lub nieaktywna.")
		return
	}
	if live.ViewOnly {
		writeErr(w, 403, "view_only", "Sesja tylko do podglądu.")
		return
	}
	var req struct {
		Events []remotedesk.InputEvent `json:"events"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Events) > 100 {
		req.Events = req.Events[:100]
	}
	live.PushInput(req.Events)
	writeJSON(w, 200, map[string]any{"ok": true, "queued": len(req.Events)})
}

// handleRemoteWS carries input + status only. Video stays on HTTP long-poll so
// layout toggles (fit/1:1) and proxy buffering cannot stall or kill the console.
func (s *Server) handleRemoteWS(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || s.Remote == nil {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	if current(r) == nil {
		writeErr(w, 401, "unauthorized", "Wymagane zalogowanie.")
		return
	}
	live := s.Remote.Get(id)
	if live == nil {
		writeErr(w, 404, "not_found", "Sesja wygasła lub nieaktywna.")
		return
	}
	ws, err := remotedesk.UpgradeWebSocket(w, r)
	if err != nil {
		writeErr(w, 400, "bad_upgrade", err.Error())
		return
	}
	defer ws.Close()

	_ = ws.WriteText(mustJSON(map[string]any{"type": "hello", "session_id": id, "view_only": live.ViewOnly, "video": "http"}))

	errCh := make(chan error, 1)
	go func() {
		for {
			op, payload, err := ws.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			switch op {
			case 0x8:
				errCh <- nil
				return
			case 0x9:
				_ = ws.WritePong(payload)
			case 0xA:
			case 0x1:
				var msg struct {
					Type   string                  `json:"type"`
					Events []remotedesk.InputEvent `json:"events"`
				}
				if json.Unmarshal(payload, &msg) != nil {
					continue
				}
				switch msg.Type {
				case "input":
					if !live.ViewOnly && len(msg.Events) > 0 {
						if len(msg.Events) > 100 {
							msg.Events = msg.Events[:100]
						}
						live.PushInput(msg.Events)
					}
				case "ping":
					_ = ws.WriteText([]byte(`{"type":"pong"}`))
				}
			}
		}
	}()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-errCh:
			return
		case <-ticker.C:
			if live.IsEnded() {
				_ = ws.WriteText([]byte(`{"type":"ended"}`))
				return
			}
			snap := live.StatusSnapshot()
			snap["type"] = "status"
			_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := ws.WriteText(mustJSON(snap)); err != nil {
				return
			}
			if err := ws.WritePing([]byte("hb")); err != nil {
				return
			}
		}
	}
}

// remoteSessionVisible hides another client's desktop session when MSP context is set.
func (s *Server) remoteSessionVisible(w http.ResponseWriter, r *http.Request, sessionID string) bool {
	var agentID string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT agent_id::text FROM remote_sessions WHERE id=$1::uuid`, sessionID).Scan(&agentID)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return false
	}
	if err != nil {
		s.internalErr(w, r, err)
		return false
	}
	ok, err := s.agentVisible(r, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return false
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return false
	}
	return true
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
