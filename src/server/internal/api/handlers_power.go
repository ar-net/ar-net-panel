package api

import (
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

var reMAC = regexp.MustCompile(`(?i)^([0-9a-f]{2}([-:])){5}[0-9a-f]{2}$|^([0-9a-f]{12})$`)

// handleAgentPower queues reboot_host or shutdown_host (Axence Windows corrective).
func (s *Server) handleAgentPower(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.CmdSigner == nil {
			writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
			return
		}
		id := chi.URLParam(r, "id")
		if !reUUID.MatchString(id) {
			writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
			return
		}
		var req struct {
			Force      *bool  `json:"force"`
			TimeoutSec int    `json:"timeout_sec"`
			Comment    string `json:"comment"`
			TOTPCode   string `json:"totp_code"`
		}
		if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
			return
		}
		if !s.agentInScope(w, r, id) {
			return
		}
		force := true
		if req.Force != nil {
			force = *req.Force
		}
		timeout := req.TimeoutSec
		if timeout < 0 {
			timeout = 0
		}
		if timeout > 600 {
			timeout = 600
		}
		if timeout == 0 && action == "reboot_host" {
			timeout = 30
		}
		comment := strings.TrimSpace(req.Comment)
		if comment == "" {
			comment = "Ar-Net panel"
		}
		typ := action
		payload := map[string]any{"force": force, "timeout_sec": timeout, "comment": comment}
		uid := current(r).User.ID
		var cmdID string
		err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
			cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, typ, payload, 30*time.Minute, &uid, &uid)
			cmdID = cid
			return audit.Entry{
				Action: "agent." + typ, ObjectType: "agent", ObjectID: id,
				Details: map[string]any{"command_id": cid, "timeout_sec": timeout},
			}, e
		})
		if err != nil {
			s.txErr(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"command_id": cmdID, "action": typ, "timeout_sec": timeout})
	}
}

// handleAgentWakeOnLan sends a magic packet (Axence Send Wake On LAN). Runs on the panel host.
func (s *Server) handleAgentWakeOnLan(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var req struct {
		MAC      string `json:"mac"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if !s.agentInScope(w, r, id) {
		return
	}
	mac := strings.TrimSpace(req.MAC)
	if mac == "" {
		// Prefer inventory.primary_mac / mac / adapters
		var inv []byte
		_ = s.Store.DB.QueryRow(r.Context(), `
			SELECT COALESCE(data, '{}'::jsonb) FROM agent_inventory
			WHERE agent_id=$1::uuid ORDER BY collected_at DESC LIMIT 1`, id).Scan(&inv)
		mac = extractMACFromInventory(inv)
	}
	if mac == "" {
		writeErr(w, 400, "mac_required", "Podaj MAC albo zbierz inventory z kartą sieciową.")
		return
	}
	norm, err := normalizeMAC(mac)
	if err != nil {
		writeErr(w, 400, "bad_mac", err.Error())
		return
	}
	if err := sendMagicPacket(norm); err != nil {
		writeErr(w, 500, "wol_failed", err.Error())
		return
	}
	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{
			Action: "agent.wake_on_lan", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"mac": formatMAC(norm)},
		}, nil
	})
	writeJSON(w, 200, map[string]any{"ok": true, "mac": formatMAC(norm)})
}

func (s *Server) agentInScope(w http.ResponseWriter, r *http.Request, agentID string) bool {
	tid, _ := requestScope(r)
	u := current(r)
	var agentTenant string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid AND status<>'revoked'`, agentID).Scan(&agentTenant)
	if err != nil || agentTenant == "" {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return false
	}
	if tid != "" && tid != agentTenant {
		writeErr(w, 403, "tenant_mismatch", "Agent nie należy do wybranego klienta.")
		return false
	}
	if u.User.Role == "client" && u.User.TenantID != "" && agentTenant != u.User.TenantID {
		writeErr(w, 403, "forbidden", "Agent poza Twoim klientem.")
		return false
	}
	return true
}

func normalizeMAC(s string) ([6]byte, error) {
	var out [6]byte
	clean := strings.ToLower(strings.NewReplacer("-", "", ":", "", ".", "", " ", "").Replace(s))
	if len(clean) != 12 {
		return out, errBadMAC
	}
	for i := 0; i < 6; i++ {
		var b byte
		for _, c := range clean[i*2 : i*2+2] {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				b |= byte(c - 'a' + 10)
			default:
				return out, errBadMAC
			}
		}
		out[i] = b
	}
	return out, nil
}

type macError string

func (e macError) Error() string { return string(e) }

const errBadMAC = macError("nieprawidłowy adres MAC")

func formatMAC(b [6]byte) string {
	return strings.ToUpper(
		strings.Join([]string{
			hex2(b[0]), hex2(b[1]), hex2(b[2]), hex2(b[3]), hex2(b[4]), hex2(b[5]),
		}, ":"))
}

func hex2(b byte) string {
	const h = "0123456789ABCDEF"
	return string([]byte{h[b>>4], h[b&0xf]})
}

func sendMagicPacket(mac [6]byte) error {
	packet := make([]byte, 6+16*6)
	for i := 0; i < 6; i++ {
		packet[i] = 0xff
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], mac[:])
	}
	addr := &net.UDPAddr{IP: net.IPv4bcast, Port: 9}
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(packet)
	return err
}

func extractMACFromInventory(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	s := string(raw)
	// Cheap scan for common keys without full parse dependency surprises.
	for _, key := range []string{`"primary_mac"`, `"mac"`, `"MacAddress"`, `"mac_address"`} {
		if i := strings.Index(s, key); i >= 0 {
			rest := s[i+len(key):]
			if j := strings.Index(rest, `"`); j >= 0 {
				rest2 := rest[j+1:]
				if k := strings.Index(rest2, `"`); k > 0 {
					cand := rest2[:k]
					if reMAC.MatchString(cand) || len(strings.NewReplacer("-", "", ":", "").Replace(cand)) == 12 {
						return cand
					}
				}
			}
		}
	}
	return ""
}
