// Package remotedesk holds in-memory frame/input state for live remote desktop sessions.
package remotedesk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"image"
	"image/draw"
	"image/jpeg"
	"sync"
	"time"
)

// Stream phases mirror soft-KVM consoles (vCenter/iDRAC-style status).
const (
	PhaseConnecting = "connecting"
	PhaseStreaming  = "streaming"
	PhaseSwitching  = "switching"
	PhaseStalled    = "stalled"
)

// InputEvent is a browser→agent control event (coordinates are 0..1 relative to frame).
type InputEvent struct {
	Type   string  `json:"type"` // mouse_move, mouse_down, mouse_up, mouse_wheel, key_down, key_up
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Button int     `json:"button,omitempty"`
	DeltaY float64 `json:"delta_y,omitempty"`
	Key    string  `json:"key,omitempty"`
	Code   string  `json:"code,omitempty"`
	Seq    int64   `json:"seq"`
}

// FrameUpdate is pushed to WebSocket viewers (full frame or dirty rect).
type FrameUpdate struct {
	Seq    int64
	Width  int
	Height int
	JPEG   []byte
	Rect   bool
	X, Y   int
	RW, RH int
}

// Live holds the latest JPEG and pending input for one session.
type Live struct {
	mu            sync.Mutex
	SessionID     string
	AgentID       string
	ViewOnly      bool
	BlockInput    bool // local user mouse/keyboard blocked (Windows BlockInput)
	MonitorIndex  int  // 0 = virtual/all; 1..N = specific display
	TokenHash     string
	FrameJPEG     []byte
	Width         int
	Height        int
	FrameSeq      int64
	Events        []InputEvent
	NextSeq       int64
	UpdatedAt     time.Time
	AgentSeen     time.Time
	Ended         bool
	HelperState   string // raw helper note / desktop label
	Desktop       string
	SecureDesktop bool
	StreamPhase   string
	ByteCount     int64
	StallCount    int
	ViaRelay      bool // Cloud Relay dial-out (agent outbound WS)
	waiters       []chan struct{}
	inputWaiters  []chan struct{}
	viewers       map[chan FrameUpdate]struct{}
}

// Hub is a process-local session bridge (frames + input). DB holds durable metadata.
type Hub struct {
	mu   sync.Mutex
	live map[string]*Live
}

func NewHub() *Hub { return &Hub{live: map[string]*Live{}} }

func NewToken() (plain, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	plain = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plain))
	hash = hex.EncodeToString(sum[:])
	return plain, hash, nil
}

func HashToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func (h *Hub) Put(l *Live) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if l.StreamPhase == "" {
		l.StreamPhase = PhaseConnecting
	}
	if l.viewers == nil {
		l.viewers = map[chan FrameUpdate]struct{}{}
	}
	h.live[l.SessionID] = l
}

func (h *Hub) Get(id string) *Live {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.live[id]
}

func (h *Hub) End(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if l, ok := h.live[id]; ok {
		l.mu.Lock()
		l.Ended = true
		l.StreamPhase = PhaseStalled
		for _, ch := range l.waiters {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		l.waiters = nil
		l.signalInputWaitersLocked()
		for ch := range l.viewers {
			close(ch)
		}
		l.viewers = map[chan FrameUpdate]struct{}{}
		l.mu.Unlock()
		delete(h.live, id)
	}
}

func (l *Live) SetHelperState(desktop, state string, secure bool, phase string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if desktop != "" {
		l.Desktop = desktop
	}
	if state != "" {
		l.HelperState = state
	}
	l.SecureDesktop = secure
	if phase != "" {
		l.StreamPhase = phase
	} else if secure {
		l.StreamPhase = PhaseSwitching
	}
	l.AgentSeen = time.Now()
	l.signalWaitersLocked()
}

func (l *Live) SetFrame(frameJPEG []byte, w, h int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.FrameJPEG = append([]byte(nil), frameJPEG...)
	if w > 0 {
		l.Width = w
	}
	if h > 0 {
		l.Height = h
	}
	l.FrameSeq++
	l.UpdatedAt = time.Now()
	l.AgentSeen = time.Now()
	l.ByteCount += int64(len(frameJPEG))
	if l.SecureDesktop {
		l.StreamPhase = PhaseSwitching
	} else {
		l.StreamPhase = PhaseStreaming
	}
	upd := FrameUpdate{
		Seq: l.FrameSeq, Width: l.Width, Height: l.Height,
		JPEG: append([]byte(nil), frameJPEG...),
	}
	l.broadcastLocked(upd)
	l.signalWaitersLocked()
}

// ApplyRect composites a dirty JPEG tile onto the last full frame (VNC-like).
func (l *Live) ApplyRect(tileJPEG []byte, x, y, rw, rh, fullW, fullH int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.FrameJPEG) < 100 {
		// No keyframe yet — treat as full frame.
		l.FrameJPEG = append([]byte(nil), tileJPEG...)
		if fullW > 0 {
			l.Width = fullW
		}
		if fullH > 0 {
			l.Height = fullH
		}
		l.FrameSeq++
		l.UpdatedAt = time.Now()
		l.AgentSeen = time.Now()
		l.ByteCount += int64(len(tileJPEG))
		l.StreamPhase = PhaseStreaming
		upd := FrameUpdate{Seq: l.FrameSeq, Width: l.Width, Height: l.Height, JPEG: append([]byte(nil), tileJPEG...)}
		l.broadcastLocked(upd)
		l.signalWaitersLocked()
		return nil
	}
	base, err := jpeg.Decode(bytes.NewReader(l.FrameJPEG))
	if err != nil {
		return err
	}
	tile, err := jpeg.Decode(bytes.NewReader(tileJPEG))
	if err != nil {
		return err
	}
	dstW, dstH := base.Bounds().Dx(), base.Bounds().Dy()
	if fullW > 0 {
		dstW = fullW
	}
	if fullH > 0 {
		dstH = fullH
	}
	canvas := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	draw.Draw(canvas, canvas.Bounds(), base, base.Bounds().Min, draw.Src)
	tr := image.Rect(x, y, x+tile.Bounds().Dx(), y+tile.Bounds().Dy())
	draw.Draw(canvas, tr, tile, tile.Bounds().Min, draw.Src)
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, canvas, &jpeg.Options{Quality: 60}); err != nil {
		return err
	}
	l.FrameJPEG = buf.Bytes()
	l.Width = dstW
	l.Height = dstH
	l.FrameSeq++
	l.UpdatedAt = time.Now()
	l.AgentSeen = time.Now()
	l.ByteCount += int64(len(tileJPEG))
	l.StreamPhase = PhaseStreaming
	// Push dirty rect to WS viewers; HTTP pollers read composited FrameJPEG.
	upd := FrameUpdate{
		Seq: l.FrameSeq, Width: l.Width, Height: l.Height,
		JPEG: append([]byte(nil), tileJPEG...),
		Rect: true, X: x, Y: y, RW: rw, RH: rh,
	}
	l.broadcastLocked(upd)
	l.signalWaitersLocked()
	return nil
}

func (l *Live) SnapshotFrame() (jpeg []byte, seq int64, w, h int, ended bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.FrameJPEG...), l.FrameSeq, l.Width, l.Height, l.Ended
}

func (l *Live) StatusSnapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	ageMs := int64(-1)
	if !l.UpdatedAt.IsZero() {
		ageMs = time.Since(l.UpdatedAt).Milliseconds()
	}
	phase := l.StreamPhase
	if phase == "" {
		phase = PhaseConnecting
	}
	if !l.Ended && ageMs > 4000 && l.FrameSeq > 0 {
		phase = PhaseStalled
	}
	return map[string]any{
		"via_relay":          l.ViaRelay,
		"stream_phase":       phase,
		"helper_state":       l.HelperState,
		"desktop":            l.Desktop,
		"secure_desktop":     l.SecureDesktop,
		"last_frame_age_ms":  ageMs,
		"frame_seq":          l.FrameSeq,
		"agent_connected":    !l.AgentSeen.IsZero(),
		"bytes_uploaded":     l.ByteCount,
		"stall_count":        l.StallCount,
		"width":              l.Width,
		"height":             l.Height,
		"block_input":        l.BlockInput,
		"view_only":          l.ViewOnly,
		"monitor_index":      l.MonitorIndex,
		"viewer_count":       len(l.viewers),
	}
}

// SetBlockInput records whether the agent should BlockInput the local user.
func (l *Live) SetBlockInput(block bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.BlockInput = block
	l.signalWaitersLocked()
}

// SetMonitorIndex selects which display the agent should capture (0 = virtual desktop).
func (l *Live) SetMonitorIndex(idx int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if idx < 0 {
		idx = 0
	}
	l.MonitorIndex = idx
	l.signalWaitersLocked()
}

func (l *Live) MarkStall() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.StallCount++
	l.StreamPhase = PhaseStalled
	l.signalWaitersLocked()
}

func (l *Live) WaitFrame(since int64, timeout time.Duration) (jpeg []byte, seq int64, w, h int, ended bool) {
	deadline := time.Now().Add(timeout)
	for {
		l.mu.Lock()
		if l.Ended {
			ended = true
			l.mu.Unlock()
			return
		}
		if len(l.FrameJPEG) > 0 && l.FrameSeq > since {
			jpeg = append([]byte(nil), l.FrameJPEG...)
			seq, w, h = l.FrameSeq, l.Width, l.Height
			l.mu.Unlock()
			return
		}
		ch := make(chan struct{}, 1)
		l.waiters = append(l.waiters, ch)
		remain := time.Until(deadline)
		l.mu.Unlock()
		if remain <= 0 {
			jpeg, seq, w, h, ended = l.SnapshotFrame()
			return
		}
		select {
		case <-ch:
		case <-time.After(remain):
			jpeg, seq, w, h, ended = l.SnapshotFrame()
			return
		}
	}
}

func (l *Live) Subscribe(buf int) chan FrameUpdate {
	l.mu.Lock()
	defer l.mu.Unlock()
	if buf < 1 {
		buf = 1
	}
	ch := make(chan FrameUpdate, buf)
	if l.viewers == nil {
		l.viewers = map[chan FrameUpdate]struct{}{}
	}
	l.viewers[ch] = struct{}{}
	if len(l.FrameJPEG) > 0 {
		ch <- FrameUpdate{
			Seq: l.FrameSeq, Width: l.Width, Height: l.Height,
			JPEG: append([]byte(nil), l.FrameJPEG...),
		}
	}
	return ch
}

func (l *Live) Unsubscribe(ch chan FrameUpdate) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.viewers[ch]; ok {
		delete(l.viewers, ch)
		close(ch)
	}
}

func (l *Live) broadcastLocked(upd FrameUpdate) {
	for ch := range l.viewers {
		select {
		case ch <- upd:
		default:
			// Drop if viewer is slow — keep latest via next full snapshot on subscribe.
		}
	}
}

func (l *Live) signalWaitersLocked() {
	for _, ch := range l.waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	l.waiters = l.waiters[:0]
}

func (l *Live) PushInput(evs []InputEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.Ended || l.ViewOnly {
		return
	}
	for _, e := range evs {
		l.NextSeq++
		e.Seq = l.NextSeq
		l.Events = append(l.Events, e)
		if len(l.Events) > 500 {
			l.Events = l.Events[len(l.Events)-500:]
		}
	}
	if len(evs) > 0 {
		l.signalInputWaitersLocked()
	}
}

func (l *Live) signalInputWaitersLocked() {
	for _, ch := range l.inputWaiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	l.inputWaiters = l.inputWaiters[:0]
}

// WaitEvents long-polls for input newer than after, so the agent gets input
// immediately without hammering the server while the operator is idle.
func (l *Live) WaitEvents(ctx context.Context, after int64, timeout time.Duration) []InputEvent {
	deadline := time.Now().Add(timeout)
	for {
		l.mu.Lock()
		pending := l.Ended
		for _, e := range l.Events {
			if e.Seq > after {
				pending = true
				break
			}
		}
		remain := time.Until(deadline)
		if pending || remain <= 0 {
			l.mu.Unlock()
			return l.TakeEvents(after)
		}
		ch := make(chan struct{}, 1)
		l.inputWaiters = append(l.inputWaiters, ch)
		l.mu.Unlock()
		t := time.NewTimer(remain)
		select {
		case <-ch:
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil
		}
		t.Stop()
	}
}

func (l *Live) TakeEvents(after int64) []InputEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.AgentSeen = time.Now()
	var out []InputEvent
	for _, e := range l.Events {
		if e.Seq > after {
			out = append(out, e)
		}
	}
	if len(out) > 0 {
		kept := l.Events[:0]
		for _, e := range l.Events {
			if e.Seq > out[len(out)-1].Seq {
				kept = append(kept, e)
			}
		}
		l.Events = kept
	}
	return out
}

func (l *Live) TouchAgent() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.AgentSeen = time.Now()
	if l.StreamPhase == PhaseConnecting {
		l.StreamPhase = PhaseSwitching
	}
}

// SetViaRelay marks the session as using Cloud Relay dial-out transport.
func (l *Live) SetViaRelay(v bool) {
	l.mu.Lock()
	l.ViaRelay = v
	l.mu.Unlock()
}

func (l *Live) AgentConnected() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.AgentSeen.IsZero()
}

func (l *Live) MarkEnded() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Ended = true
	l.signalWaitersLocked()
	l.signalInputWaitersLocked()
}

func (l *Live) IsEnded() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.Ended
}
