package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// enqueueDataGuardApply pushes apply_dataguard_acls to active agents.
// When adGroupID is set, only agents with a logged-on user in that AD group (synced cache) are targeted.
// When base["agent_id"] is a UUID, only that host is targeted and host-scoped ACLs are included.
func (s *Server) enqueueDataGuardApply(r *http.Request, tenantID, branchID, adGroupID string, base map[string]any) int {
	if s.CmdSigner == nil || tenantID == "" {
		return 0
	}
	payload := map[string]any{}
	for k, v := range base {
		payload[k] = v
	}
	targetAgent, _ := base["agent_id"].(string)
	targetAgent = strings.TrimSpace(targetAgent)

	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}

	var agentIDs []string
	if targetAgent != "" && reUUID.MatchString(targetAgent) {
		agentIDs = []string{targetAgent}
	} else if adGroupID != "" && reUUID.MatchString(adGroupID) {
		agentIDs, _ = s.Store.AgentIDsForADGroup(r.Context(), tenantID, branchID, adGroupID)
	} else {
		q := `SELECT id::text FROM agents WHERE tenant_id=$1::uuid AND status='active'`
		args := []any{tenantID}
		if branchID != "" && reUUID.MatchString(branchID) {
			q += ` AND (branch_id IS NULL OR branch_id=$2::uuid)`
			args = append(args, branchID)
		}
		q += ` LIMIT 500`
		rows, err := s.Store.DB.Query(r.Context(), q, args...)
		if err != nil {
			return 0
		}
		defer rows.Close()
		for rows.Next() {
			var agentID string
			if rows.Scan(&agentID) == nil {
				agentIDs = append(agentIDs, agentID)
			}
		}
	}
	if adGroupID != "" {
		payload["ad_group_id"] = adGroupID
	}

	n := 0
	for _, agentID := range agentIDs {
		agentID := agentID
		agentPayload := map[string]any{}
		for k, v := range payload {
			agentPayload[k] = v
		}
		aclRows, err := s.Store.DB.Query(r.Context(), `
			SELECT principal_type, principal, can_read, can_write, can_execute, scope,
			       COALESCE(path_prefix,''), COALESCE(deny_paths,'[]'::jsonb)
			FROM dataguard_acls
			WHERE tenant_id=$1::uuid
			  AND ($2='' OR branch_id IS NULL OR branch_id=$2::uuid)
			  AND (agent_id IS NULL OR agent_id=$3::uuid)
			ORDER BY created_at DESC LIMIT 200`, tenantID, branchID, agentID)
		if err == nil {
			var acls []map[string]any
			denyWrite := false
			var pathPrefixes []string
			var denyPaths []string
			seenPrefix := map[string]struct{}{}
			seenDeny := map[string]struct{}{}
			for aclRows.Next() {
				var pType, principal, scope, pathPrefix string
				var canRead, canWrite, canExec bool
				var denyRaw []byte
				if aclRows.Scan(&pType, &principal, &canRead, &canWrite, &canExec, &scope, &pathPrefix, &denyRaw) != nil {
					continue
				}
				var denyList []string
				_ = json.Unmarshal(denyRaw, &denyList)
				acls = append(acls, map[string]any{
					"principal_type": pType, "principal": principal,
					"can_read": canRead, "can_write": canWrite, "can_execute": canExec, "scope": scope,
					"path_prefix": pathPrefix, "deny_paths": denyList,
				})
				if !canWrite && (scope == "" || scope == "removable" || scope == "all" || scope == "*" || scope == "usb" || scope == "wpd") {
					denyWrite = true
				}
				pp := strings.TrimSpace(pathPrefix)
				if pp != "" {
					if _, ok := seenPrefix[strings.ToLower(pp)]; !ok {
						seenPrefix[strings.ToLower(pp)] = struct{}{}
						pathPrefixes = append(pathPrefixes, pp)
					}
				}
				for _, d := range denyList {
					d = strings.TrimSpace(d)
					if d == "" {
						continue
					}
					if _, ok := seenDeny[strings.ToLower(d)]; !ok {
						seenDeny[strings.ToLower(d)] = struct{}{}
						denyPaths = append(denyPaths, d)
					}
				}
			}
			aclRows.Close()
			if acls == nil {
				acls = []map[string]any{}
			}
			agentPayload["acls"] = acls
			agentPayload["deny_write_removable"] = denyWrite
			agentPayload["path_prefixes"] = pathPrefixes
			agentPayload["deny_paths"] = denyPaths
		}

		// Attach per-principal device class block overrides (Phase 4).
		// The agent uses these to apply user-scoped deny rules on logon.
		ppRows, ppErr := s.Store.DB.Query(r.Context(), `
			SELECT principal, COALESCE(principal_sid,''),
			       block_bluetooth, block_serial, block_irda, block_1394,
			       block_imaging, block_wpd, block_cd_dvd, deny_write_removable
			FROM dataguard_device_policy_principals
			WHERE tenant_id=$1::uuid
			ORDER BY principal
			LIMIT 500`, tenantID)
		if ppErr == nil {
			var principalPolicies []map[string]any
			for ppRows.Next() {
				var principal, sid string
				var bt, serial, irda, b1394, imaging, wpd, cd, denyW bool
				if ppRows.Scan(&principal, &sid, &bt, &serial, &irda, &b1394, &imaging, &wpd, &cd, &denyW) == nil {
					principalPolicies = append(principalPolicies, map[string]any{
						"principal":            principal,
						"principal_sid":         sid,
						"block_bluetooth":       bt,
						"block_serial":          serial,
						"block_irda":            irda,
						"block_1394":            b1394,
						"block_imaging":         imaging,
						"block_wpd":             wpd,
						"block_cd_dvd":          cd,
						"deny_write_removable":  denyW,
					})
				}
			}
			ppRows.Close()
			if principalPolicies == nil {
				principalPolicies = []map[string]any{}
			}
			agentPayload["principal_device_policies"] = principalPolicies
		}
		_ = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
			var reqBy, apprBy *string
			if uid != "" {
				reqBy, apprBy = &uid, &uid
			}
			_, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "apply_dataguard_acls", agentPayload, 2*time.Hour, reqBy, apprBy)
			if e == nil {
				n++
			}
			return e
		})
	}
	return n
}

func (s *Server) validateADGroupTenant(ctx context.Context, tenantID, adGroupID string) bool {
	if tenantID == "" || adGroupID == "" || !reUUID.MatchString(adGroupID) {
		return adGroupID == ""
	}
	var tid string
	err := s.Store.DB.QueryRow(ctx, `SELECT tenant_id::text FROM ad_groups WHERE id=$1::uuid`, adGroupID).Scan(&tid)
	return err == nil && tid == tenantID
}