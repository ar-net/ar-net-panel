// Package remotedesk holds in-memory frame/input state for live remote desktop sessions.
package remotedesk

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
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

// Live holds the latest JPEG and pending input for one session.
type Live struct {
	mu         sync.Mutex
	SessionID  string
	AgentID    string
	ViewOnly   bool
	TokenHash  string
	FrameJPEG  []byte
	Width      int
	Height     int
	FrameSeq   int64
	Events     []InputEvent
	NextSeq    int64
	UpdatedAt  time.Time
	AgentSeen  time.Time
	Ended      bool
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
		l.mu.Unlock()
		delete(h.live, id)
	}
}

func (l *Live) SetFrame(jpeg []byte, w, h int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.FrameJPEG = append([]byte(nil), jpeg...)
	if w > 0 {
		l.Width = w
	}
	if h > 0 {
		l.Height = h
	}
	l.FrameSeq++
	l.UpdatedAt = time.Now()
	l.AgentSeen = time.Now()
}

func (l *Live) SnapshotFrame() (jpeg []byte, seq int64, w, h int, ended bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.FrameJPEG...), l.FrameSeq, l.Width, l.Height, l.Ended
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
		// drop consumed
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
}

func (l *Live) IsEnded() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.Ended
}
