package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleDGDevicePrincipals(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, COALESCE(policy_id::text,''), principal, COALESCE(principal_sid,''),
		       block_bluetooth, block_serial, block_irda, block_1394, block_imaging, block_wpd, block_cd_dvd,
		       deny_write_removable, created_at, updated_at
		FROM dataguard_device_policy_principals
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY principal LIMIT 2000`, tid)
	if err != nil {
		if strings.Contains(err.Error(), "dataguard_device_policy_principals") {
			writeJSON(w, 200, map[string]any{"principals": []any{}})
			return
		}
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, policyID, principal, sid string
		var bt, serial, irda, b1394, imaging, wpd, cd, deny bool
		var created, updated time.Time
		if rows.Scan(&id, &tenantID, &policyID, &principal, &sid, &bt, &serial, &irda, &b1394, &imaging, &wpd, &cd, &deny, &created, &updated) != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "policy_id": policyID,
			"principal": principal, "principal_sid": sid,
			"block_bluetooth": bt, "block_serial": serial, "block_irda": irda, "block_1394": b1394,
			"block_imaging": imaging, "block_wpd": wpd, "block_cd_dvd": cd,
			"deny_write_removable": deny, "created_at": created, "updated_at": updated,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"principals": list})
}

func (s *Server) handleDGDevicePrincipalPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Principal         string `json:"principal"`
		PrincipalSID      string `json:"principal_sid"`
		BlockBT           bool   `json:"block_bluetooth"`
		BlockSerial       bool   `json:"block_serial"`
		BlockIRDA         bool   `json:"block_irda"`
		Block1394         bool   `json:"block_1394"`
		BlockImaging      bool   `json:"block_imaging"`
		BlockWPD          bool   `json:"block_wpd"`
		BlockCD           bool   `json:"block_cd_dvd"`
		DenyWriteRemovable bool  `json:"deny_write_removable"`
		TOTPCode          string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wymagany kontekst tenanta.")
		return
	}
	principal := strings.TrimSpace(req.Principal)
	if principal == "" {
		writeErr(w, 400, "bad_principal", "Podaj principal (DOMAIN\\user lub SID).")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO dataguard_device_policy_principals
			  (tenant_id, principal, principal_sid, block_bluetooth, block_serial, block_irda, block_1394,
			   block_imaging, block_wpd, block_cd_dvd, deny_write_removable, updated_at)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
			ON CONFLICT (tenant_id, principal) DO UPDATE SET
			  principal_sid=EXCLUDED.principal_sid,
			  block_bluetooth=EXCLUDED.block_bluetooth, block_serial=EXCLUDED.block_serial,
			  block_irda=EXCLUDED.block_irda, block_1394=EXCLUDED.block_1394,
			  block_imaging=EXCLUDED.block_imaging, block_wpd=EXCLUDED.block_wpd,
			  block_cd_dvd=EXCLUDED.block_cd_dvd, deny_write_removable=EXCLUDED.deny_write_removable,
			  updated_at=now()
			RETURNING id::text`,
			tid, principal, strings.TrimSpace(req.PrincipalSID),
			req.BlockBT, req.BlockSerial, req.BlockIRDA, req.Block1394,
			req.BlockImaging, req.BlockWPD, req.BlockCD, req.DenyWriteRemovable).Scan(&id)
		return audit.Entry{Action: "dataguard.device_principal_put", ObjectType: "dg_device_principal", ObjectID: id,
			Details: map[string]any{"principal": principal}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	queued := s.enqueueDataGuardApply(r, tid, "", "", map[string]any{
		"block_bluetooth": req.BlockBT, "block_serial": req.BlockSerial, "block_irda": req.BlockIRDA,
		"block_1394": req.Block1394, "block_imaging": req.BlockImaging, "block_wpd": req.BlockWPD,
		"block_cd_dvd": req.BlockCD, "deny_write_removable": req.DenyWriteRemovable,
		"principal": principal, "principal_sid": strings.TrimSpace(req.PrincipalSID),
		"scope": "principal",
	})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "commands_queued": queued})
}

func (s *Server) handleDGDevicePrincipalDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			DELETE FROM dataguard_device_policy_principals
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "dataguard.device_principal_delete", ObjectType: "dg_device_principal", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
