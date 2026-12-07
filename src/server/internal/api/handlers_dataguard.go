package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleDataGuardPolicies(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT p.id::text, p.tenant_id::text, t.name, COALESCE(p.branch_id::text,''), COALESCE(b.name,''),
			p.name, p.mode, p.enabled, p.allow_list,
			COALESCE(p.ad_group_id::text,''), COALESCE(g.name,''),
			COALESCE(p.allow_encrypted_removable,false),
			COALESCE(p.block_unencrypted,false),
			COALESCE(p.exclude_printers,false),
			COALESCE(p.network_map_id::text,''), COALESCE(m.name,''),
			COALESCE(p.agent_id::text,''), COALESCE(ag.hostname,''),
			COALESCE(p.encrypted_cert_thumbprints,'[]'::jsonb),
			p.created_at
		FROM usb_policies p
		JOIN tenants t ON t.id=p.tenant_id
		LEFT JOIN branches b ON b.id=p.branch_id
		LEFT JOIN ad_groups g ON g.id=p.ad_group_id
		LEFT JOIN network_maps m ON m.id=p.network_map_id
		LEFT JOIN agents ag ON ag.id=p.agent_id
		WHERE ($1='' OR p.tenant_id=$1::uuid) AND ($2='' OR p.branch_id IS NULL OR p.branch_id=$2::uuid)
		ORDER BY t.name, COALESCE(b.name,''), p.name`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, branchID, branchName, name, mode, adGroupID, adGroupName string
		var mapID, mapName, agentID, hostname string
		var enabled, allowEnc, blockUnenc, exclPrint bool
		var allow, thumbs []byte
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &branchID, &branchName, &name, &mode, &enabled, &allow, &adGroupID, &adGroupName, &allowEnc, &blockUnenc, &exclPrint, &mapID, &mapName, &agentID, &hostname, &thumbs, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var allowList any = []any{}
		_ = json.Unmarshal(allow, &allowList)
		var thumbList any = []any{}
		_ = json.Unmarshal(thumbs, &thumbList)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant, "branch_id": branchID, "branch": branchName,
			"name": name, "mode": mode, "enabled": enabled, "allow_list": allowList,
			"allow_encrypted_removable": allowEnc, "block_unencrypted": blockUnenc, "exclude_printers": exclPrint,
			"encrypted_cert_thumbprints": thumbList,
			"ad_group_id": nzEmptyUSB(adGroupID), "ad_group_name": adGroupName,
			"network_map_id": nzEmptyUSB(mapID), "network_map_name": mapName,
			"agent_id": nzEmptyUSB(agentID), "agent_hostname": hostname,
			"created_at": created,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"policies": list})
}

func (s *Server) handleDataGuardPolicyCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID                   string   `json:"tenant_id"`
		BranchID                   string   `json:"branch_id"`
		ADGroupID                  string   `json:"ad_group_id"`
		NetworkMapID               string   `json:"network_map_id"`
		AgentID                    string   `json:"agent_id"`
		Name                       string   `json:"name"`
		Mode                       string   `json:"mode"`
		AllowList                  []string `json:"allow_list"`
		AllowEncryptedRemovable    bool     `json:"allow_encrypted_removable"`
		BlockUnencrypted           bool     `json:"block_unencrypted"`
		ExcludePrinters            bool     `json:"exclude_printers"`
		EncryptedCertThumbprints   []string `json:"encrypted_cert_thumbprints"`
		TOTPCode                   string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, bid := requestScope(r)
	if tid != "" {
		req.TenantID = tid
		if bid != "" {
			req.BranchID = bid
		}
	}
	if req.TenantID == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta (tenant).")
		return
	}
	if req.BranchID != "" {
		var branchTenant string
		if err := s.Store.DB.QueryRow(r.Context(), `SELECT tenant_id::text FROM branches WHERE id=$1::uuid`, req.BranchID).Scan(&branchTenant); err != nil {
			writeErr(w, 404, "not_found", "Oddział nie istnieje.")
			return
		}
		if branchTenant != req.TenantID {
			writeErr(w, 400, "bad_request", "Oddział nie należy do wybranego klienta.")
			return
		}
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = "USB policy"
	}
	if req.Mode != "block" {
		req.Mode = "audit"
	}
	adGroupID := strings.TrimSpace(req.ADGroupID)
	if adGroupID != "" && !s.validateADGroupTenant(r.Context(), req.TenantID, adGroupID) {
		writeErr(w, 400, "ad_group_invalid", "Grupa AD nie należy do tego klienta.")
		return
	}
	mapID := strings.TrimSpace(req.NetworkMapID)
	if mapID != "" && !reUUID.MatchString(mapID) {
		writeErr(w, 400, "bad_map", "network_map_id nieprawidłowe.")
		return
	}
	agentID := strings.TrimSpace(req.AgentID)
	if agentID != "" && !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_agent", "agent_id nieprawidłowe.")
		return
	}
	if req.AllowList == nil {
		req.AllowList = []string{}
	}
	thumbs := normalizeCertThumbprints(req.EncryptedCertThumbprints)
	allowJSON, _ := json.Marshal(req.AllowList)
	thumbsJSON, _ := json.Marshal(thumbs)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO usb_policies (tenant_id, branch_id, name, mode, allow_list, ad_group_id,
				allow_encrypted_removable, block_unencrypted, exclude_printers, network_map_id, agent_id, encrypted_cert_thumbprints)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5::jsonb, NULLIF($6,'')::uuid, $7, $8, $9,
				NULLIF($10,'')::uuid, NULLIF($11,'')::uuid, $12::jsonb) RETURNING id::text`,
			req.TenantID, req.BranchID, req.Name, req.Mode, allowJSON, adGroupID,
			req.AllowEncryptedRemovable, req.BlockUnencrypted, req.ExcludePrinters, mapID, agentID, thumbsJSON).Scan(&id)
		return audit.Entry{Action: "dataguard.policy_create", ObjectType: "usb_policy", ObjectID: id,
			Details: map[string]any{"tenant_id": req.TenantID, "mode": req.Mode, "name": req.Name,
				"network_map_id": mapID, "agent_id": agentID,
				"allow_encrypted_removable": req.AllowEncryptedRemovable, "block_unencrypted": req.BlockUnencrypted,
				"exclude_printers": req.ExcludePrinters, "encrypted_cert_thumbprints": len(thumbs)}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	queued := s.enqueueDataGuardApply(r, req.TenantID, req.BranchID, adGroupID, map[string]any{})
	writeJSON(w, 201, map[string]any{"ok": true, "id": id, "commands_queued": queued})
}

func (s *Server) handleDataGuardPolicyDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	var tenantID, branchID, adGroupID string
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, COALESCE(branch_id::text,''), COALESCE(ad_group_id::text,'')
		FROM usb_policies WHERE id=$1::uuid`, id).Scan(&tenantID, &branchID, &adGroupID)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM usb_policies WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "dataguard.policy_delete", ObjectType: "usb_policy", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	queued := 0
	if tenantID != "" {
		queued = s.enqueueDataGuardApply(r, tenantID, branchID, adGroupID, map[string]any{})
	}
	writeJSON(w, 200, map[string]any{"ok": true, "commands_queued": queued})
}

// handleDataGuardPolicyPatch updates mode / allow-list / encrypted USB flags on an existing policy.
func (s *Server) handleDataGuardPolicyPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono polityki.")
		return
	}
	var req struct {
		Name                     *string  `json:"name"`
		Mode                     *string  `json:"mode"`
		Enabled                  *bool    `json:"enabled"`
		AllowList                []string `json:"allow_list"`
		AllowEncryptedRemovable  *bool    `json:"allow_encrypted_removable"`
		BlockUnencrypted         *bool    `json:"block_unencrypted"`
		ExcludePrinters          *bool    `json:"exclude_printers"`
		EncryptedCertThumbprints []string `json:"encrypted_cert_thumbprints"`
		TOTPCode                 string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	var tenantID, branchID, adGroupID string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, COALESCE(branch_id::text,''), COALESCE(ad_group_id::text,'')
		FROM usb_policies WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).
		Scan(&tenantID, &branchID, &adGroupID)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono polityki.")
		return
	}
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.Name != nil {
			n := strings.TrimSpace(*req.Name)
			if n == "" {
				n = "USB policy"
			}
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET name=$2 WHERE id=$1::uuid`, id, n); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Mode != nil {
			mode := "audit"
			if strings.TrimSpace(*req.Mode) == "block" {
				mode = "block"
			}
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET mode=$2 WHERE id=$1::uuid`, id, mode); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Enabled != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET enabled=$2 WHERE id=$1::uuid`, id, *req.Enabled); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.AllowList != nil {
			allowJSON, _ := json.Marshal(req.AllowList)
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET allow_list=$2::jsonb WHERE id=$1::uuid`, id, allowJSON); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.AllowEncryptedRemovable != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET allow_encrypted_removable=$2 WHERE id=$1::uuid`, id, *req.AllowEncryptedRemovable); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.BlockUnencrypted != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET block_unencrypted=$2 WHERE id=$1::uuid`, id, *req.BlockUnencrypted); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.ExcludePrinters != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET exclude_printers=$2 WHERE id=$1::uuid`, id, *req.ExcludePrinters); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.EncryptedCertThumbprints != nil {
			thumbs := normalizeCertThumbprints(req.EncryptedCertThumbprints)
			thumbsJSON, _ := json.Marshal(thumbs)
			if _, e := tx.Exec(r.Context(), `UPDATE usb_policies SET encrypted_cert_thumbprints=$2::jsonb WHERE id=$1::uuid`, id, thumbsJSON); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "dataguard.policy_patch", ObjectType: "usb_policy", ObjectID: id,
			Details: map[string]any{"tenant_id": tenantID}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	queued := s.enqueueDataGuardApply(r, tenantID, branchID, adGroupID, map[string]any{})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "commands_queued": queued})
}

func nzEmptyUSB(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func normalizeCertThumbprints(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, raw := range in {
		t := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), " ", ""))
		t = strings.ReplaceAll(t, ":", "")
		if t == "" || len(t) < 8 {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
		if len(out) >= 64 {
			break
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func (s *Server) handleDataGuardUSBEvents(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.id, e.observed_at, COALESCE(e.agent_id::text,''), COALESCE(a.hostname,''),
		       e.device_id, e.device_name, e.device_class, e.action
		FROM usb_events e
		LEFT JOIN agents a ON a.id=e.agent_id
		WHERE ($1='' OR e.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY e.observed_at DESC LIMIT 200`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var at time.Time
		var agentID, host, did, dname, dclass, action string
		if err := rows.Scan(&id, &at, &agentID, &host, &did, &dname, &dclass, &action); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "observed_at": at, "agent_id": agentID, "hostname": host,
			"device_id": did, "device_name": dname, "device_class": dclass, "action": action,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"events": list})
}

func (s *Server) fireNotify(ev notify.Event) {
	if s.Notify == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s.Notify.Send(ctx, ev)
	}()
}
