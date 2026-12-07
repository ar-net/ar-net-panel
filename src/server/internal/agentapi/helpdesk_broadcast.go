package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// handleHelpdeskBroadcastAck records that the agent (or interactive Windows account) read a broadcast.
func (h *Handler) handleHelpdeskBroadcastAck(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	bcastID := chi.URLParam(r, "id")
	if !reUUID.MatchString(bcastID) {
		writeErr(w, 404, "not_found", "Nie znaleziono komunikatu.")
		return
	}
	var req struct {
		WindowsAccount string `json:"windows_account"`
	}
	// Empty body is valid (ack without windows_account).
	raw, errRead := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if errRead != nil {
		writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
		return
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if json.Unmarshal(raw, &req) != nil {
			writeErr(w, 400, "bad_request", "Nieprawidłowe dane wejściowe.")
			return
		}
	}
	winAcct := cleanText(strings.TrimSpace(req.WindowsAccount), 128)

	err := pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(r.Context(), `
			SELECT EXISTS(
				SELECT 1 FROM hd_broadcasts b
				WHERE b.id=$1::uuid
				  AND (b.tenant_id IS NULL OR b.tenant_id::text = NULLIF($2,''))
			)`, bcastID, a.TenantID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return apiErr{404, "not_found", ""}
		}
		_, err := tx.Exec(r.Context(), `
			INSERT INTO hd_broadcast_acks (broadcast_id, agent_id, ack_at, windows_account)
			VALUES ($1::uuid, $2::uuid, now(), NULLIF($3,''))
			ON CONFLICT (broadcast_id, agent_id) DO UPDATE
			  SET ack_at=now(), windows_account=COALESCE(NULLIF(EXCLUDED.windows_account,''), hd_broadcast_acks.windows_account)`,
			bcastID, a.ID, winAcct)
		return err
	})
	var ae apiErr
	if errors.As(err, &ae) {
		writeErr(w, ae.status, ae.code, "Nie znaleziono komunikatu.")
		return
	}
	if err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// applyHDBroadcastDelivery records tray/command delivery for broadcast read-receipt stats.
func applyHDBroadcastDelivery(ctx context.Context, tx pgx.Tx, agentID string, payload json.RawMessage) error {
	var pl struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(payload, &pl) != nil || pl.ID == "" || !reUUID.MatchString(pl.ID) {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO hd_broadcast_deliveries (broadcast_id, agent_id)
		VALUES ($1::uuid, $2::uuid)
		ON CONFLICT DO NOTHING`, pl.ID, agentID)
	return err
}