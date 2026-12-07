package api

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleAgentWingetCollect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Max      int    `json:"max"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	payload := map[string]any{}
	if req.Max > 0 {
		payload["max"] = req.Max
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "collect_winget", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.collect_winget", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "collect_winget"})
}

func (s *Server) handleAgentWingetInventory(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, package_id, name, version, available_version, source, upgrade_available, scanned_at
		FROM inventory_winget_packages WHERE agent_id=$1::uuid
		ORDER BY upgrade_available DESC, name, package_id LIMIT 5000`, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var pkgID, name, version, avail, source string
		var upgrade bool
		var scanned time.Time
		if err := rows.Scan(&id, &pkgID, &name, &version, &avail, &source, &upgrade, &scanned); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "package_id": pkgID, "name": name, "version": version,
			"available_version": avail, "source": source, "upgrade_available": upgrade,
			"scanned_at": scanned,
		})
	}
	writeJSON(w, 200, map[string]any{"packages": nz(list), "count": len(list)})
}

// handleInventoryWingetUpgrades lists packages with available upgrades across agents (fleet hub).
func (s *Server) handleInventoryWingetUpgrades(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, COALESCE(a.hostname,''), COALESCE(t.name,''),
		       p.package_id, COALESCE(p.name,''), COALESCE(p.version,''),
		       COALESCE(p.available_version,''), COALESCE(p.source,''), p.scanned_at
		FROM inventory_winget_packages p
		JOIN agents a ON a.id = p.agent_id
		LEFT JOIN tenants t ON t.id = a.tenant_id
		WHERE p.upgrade_available
		  AND a.status <> 'revoked'
		  AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY p.name, a.hostname
		LIMIT 2000`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var agentID, host, client, pkgID, name, ver, avail, source string
		var scanned time.Time
		if err := rows.Scan(&agentID, &host, &client, &pkgID, &name, &ver, &avail, &source, &scanned); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"agent_id": agentID, "hostname": host, "client": client,
			"package_id": pkgID, "name": name, "version": ver,
			"available_version": avail, "source": source, "scanned_at": scanned,
		})
	}
	writeJSON(w, 200, map[string]any{"upgrades": nz(list), "count": len(list)})
}
