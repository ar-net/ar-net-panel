package remotedesk

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WSConn is a minimal RFC6455 server-side connection (no external deps).
// Writes are serialized, so reader and writer goroutines may share one conn.
type WSConn struct {
	c  net.Conn
	r  *bufio.Reader
	wm sync.Mutex
}

// UpgradeWebSocket performs the HTTP→WebSocket handshake and returns a conn.
func UpgradeWebSocket(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("not a websocket upgrade")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response does not support hijack")
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	conn, buf, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := buf.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := buf.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &WSConn{c: conn, r: buf.Reader}, nil
}

func (w *WSConn) Close() error {
	if w == nil || w.c == nil {
		return nil
	}
	return w.c.Close()
}

func (w *WSConn) SetReadDeadline(t time.Time) error  { return w.c.SetReadDeadline(t) }
func (w *WSConn) SetWriteDeadline(t time.Time) error { return w.c.SetWriteDeadline(t) }

func (w *WSConn) WriteText(b []byte) error   { return w.writeFrame(0x1, b) }
func (w *WSConn) WriteBinary(b []byte) error { return w.writeFrame(0x2, b) }
func (w *WSConn) WritePing(b []byte) error   { return w.writeFrame(0x9, b) }
func (w *WSConn) WritePong(b []byte) error   { return w.writeFrame(0xA, b) }

// WriteClose sends a normal-closure (1000) close frame.
func (w *WSConn) WriteClose() error { return w.writeFrame(0x8, []byte{0x03, 0xE8}) }

func (w *WSConn) writeFrame(opcode byte, payload []byte) error {
	n := len(payload)
	hdr := make([]byte, 0, 10+n)
	hdr = append(hdr, 0x80|opcode)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n < 65536:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	frame := append(hdr, payload...)
	w.wm.Lock()
	defer w.wm.Unlock()
	_ = w.c.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := w.c.Write(frame)
	return err
}

// ReadMessage returns opcode (1 text, 2 binary, 8 close, 9 ping, 10 pong) and payload.
// Fragmented data messages are reassembled; control frames are returned as they arrive.
func (w *WSConn) ReadMessage() (opcode byte, payload []byte, err error) {
	var msgOp byte
	var msg []byte
	for {
		fin, op, data, err := w.readFrame()
		if err != nil {
			return 0, nil, err
		}
		if op >= 0x8 {
			return op, data, nil
		}
		if op != 0 {
			msgOp, msg = op, data
		} else {
			msg = append(msg, data...)
		}
		if len(msg) > 4<<20 {
			return 0, nil, errors.New("payload too large")
		}
		if fin {
			return msgOp, msg, nil
		}
	}
}

func (w *WSConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	_ = w.c.SetReadDeadline(time.Now().Add(120 * time.Second))
	h := make([]byte, 2)
	if _, err = io.ReadFull(w.r, h); err != nil {
		return false, 0, nil, err
	}
	fin = h[0]&0x80 != 0
	opcode = h[0] & 0x0F
	masked := h[1]&0x80 != 0
	n := int(h[1] & 0x7F)
	switch n {
	case 126:
		ext := make([]byte, 2)
		if _, err = io.ReadFull(w.r, ext); err != nil {
			return false, 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err = io.ReadFull(w.r, ext); err != nil {
			return false, 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(ext))
	}
	if n < 0 || n > 4<<20 {
		return false, 0, nil, errors.New("payload too large")
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(w.r, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, n)
	if n > 0 {
		if _, err = io.ReadFull(w.r, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}
