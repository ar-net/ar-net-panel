package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

// seedHDDefaultsForTenant copies global HelpDesk templates (NULL tenant) onto tid
// when the tenant has zero categories / SLA / fields. Idempotent.
func seedHDDefaultsForTenant(ctx context.Context, db *pgxpool.Pool, tid string) (cats, sla, fields int64, err error) {
	if tid == "" {
		return 0, 0, 0, nil
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback(ctx)

	cats, err = copyHDGlobals(ctx, tx, tid, `
		INSERT INTO hd_ticket_categories (tenant_id, name, description)
		SELECT $1::uuid, g.name, g.description
		FROM hd_ticket_categories g
		WHERE g.tenant_id IS NULL
		  AND NOT EXISTS (SELECT 1 FROM hd_ticket_categories x WHERE x.tenant_id=$1::uuid)`)
	if err != nil {
		return 0, 0, 0, err
	}
	sla, err = copyHDGlobals(ctx, tx, tid, `
		INSERT INTO hd_sla_policies (tenant_id, name, priority, respond_minutes, resolve_minutes, business_hours)
		SELECT $1::uuid, g.name, g.priority, g.respond_minutes, g.resolve_minutes, g.business_hours
		FROM hd_sla_policies g
		WHERE g.tenant_id IS NULL
		  AND NOT EXISTS (SELECT 1 FROM hd_sla_policies x WHERE x.tenant_id=$1::uuid)`)
	if err != nil {
		return 0, 0, 0, err
	}
	fields, err = copyHDGlobals(ctx, tx, tid, `
		INSERT INTO hd_ticket_field_defs (tenant_id, field_key, label, field_type, options, required, sort_order, enabled)
		SELECT $1::uuid, g.field_key, g.label, g.field_type, g.options, g.required, g.sort_order, g.enabled
		FROM hd_ticket_field_defs g
		WHERE g.tenant_id IS NULL
		  AND NOT EXISTS (SELECT 1 FROM hd_ticket_field_defs x WHERE x.tenant_id=$1::uuid)`)
	if err != nil {
		return 0, 0, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, 0, err
	}
	return cats, sla, fields, nil
}

func copyHDGlobals(ctx context.Context, tx pgx.Tx, tid, sql string) (int64, error) {
	tag, err := tx.Exec(ctx, sql, tid)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// handleHDSeedDefaults copies global HelpDesk templates onto the current Atlas/tenant scope.
func (s *Server) handleHDSeedDefaults(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		TOTPCode string `json:"totp_code"`
		Force    bool   `json:"force"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta (Atlas), aby wstawić wzorce domyślne.")
		return
	}
	if !reUUID.MatchString(tid) {
		writeErr(w, 400, "bad_tenant", "Nieprawidłowy identyfikator klienta.")
		return
	}

	var cats, sla, fields, kb int64
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var e error
		if req.Force {
			tag, e1 := tx.Exec(r.Context(), `
				INSERT INTO hd_ticket_categories (tenant_id, name, description)
				SELECT $1::uuid, g.name, g.description
				FROM hd_ticket_categories g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (
				    SELECT 1 FROM hd_ticket_categories x
				    WHERE x.tenant_id=$1::uuid AND lower(x.name)=lower(g.name))`, tid)
			if e1 != nil {
				return audit.Entry{}, e1
			}
			cats = tag.RowsAffected()
			tag, e1 = tx.Exec(r.Context(), `
				INSERT INTO hd_sla_policies (tenant_id, name, priority, respond_minutes, resolve_minutes, business_hours)
				SELECT $1::uuid, g.name, g.priority, g.respond_minutes, g.resolve_minutes, g.business_hours
				FROM hd_sla_policies g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (
				    SELECT 1 FROM hd_sla_policies x
				    WHERE x.tenant_id=$1::uuid AND lower(x.name)=lower(g.name))`, tid)
			if e1 != nil {
				return audit.Entry{}, e1
			}
			sla = tag.RowsAffected()
			tag, e1 = tx.Exec(r.Context(), `
				INSERT INTO hd_ticket_field_defs (tenant_id, field_key, label, field_type, options, required, sort_order, enabled)
				SELECT $1::uuid, g.field_key, g.label, g.field_type, g.options, g.required, g.sort_order, g.enabled
				FROM hd_ticket_field_defs g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (
				    SELECT 1 FROM hd_ticket_field_defs x
				    WHERE x.tenant_id=$1::uuid AND lower(x.field_key)=lower(g.field_key))`, tid)
			if e1 != nil {
				return audit.Entry{}, e1
			}
			fields = tag.RowsAffected()
			tag, e1 = tx.Exec(r.Context(), `
				INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
				SELECT $1::uuid, g.title, g.body_md, g.tags, g.published
				FROM hd_kb_articles g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (
				    SELECT 1 FROM hd_kb_articles x
				    WHERE x.tenant_id=$1::uuid AND lower(x.title)=lower(g.title))`, tid)
			if e1 != nil {
				return audit.Entry{}, e1
			}
			kb = tag.RowsAffected()
		} else {
			cats, e = copyHDGlobals(r.Context(), tx, tid, `
				INSERT INTO hd_ticket_categories (tenant_id, name, description)
				SELECT $1::uuid, g.name, g.description
				FROM hd_ticket_categories g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (SELECT 1 FROM hd_ticket_categories x WHERE x.tenant_id=$1::uuid)`)
			if e != nil {
				return audit.Entry{}, e
			}
			sla, e = copyHDGlobals(r.Context(), tx, tid, `
				INSERT INTO hd_sla_policies (tenant_id, name, priority, respond_minutes, resolve_minutes, business_hours)
				SELECT $1::uuid, g.name, g.priority, g.respond_minutes, g.resolve_minutes, g.business_hours
				FROM hd_sla_policies g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (SELECT 1 FROM hd_sla_policies x WHERE x.tenant_id=$1::uuid)`)
			if e != nil {
				return audit.Entry{}, e
			}
			fields, e = copyHDGlobals(r.Context(), tx, tid, `
				INSERT INTO hd_ticket_field_defs (tenant_id, field_key, label, field_type, options, required, sort_order, enabled)
				SELECT $1::uuid, g.field_key, g.label, g.field_type, g.options, g.required, g.sort_order, g.enabled
				FROM hd_ticket_field_defs g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (SELECT 1 FROM hd_ticket_field_defs x WHERE x.tenant_id=$1::uuid)`)
			if e != nil {
				return audit.Entry{}, e
			}
			kb, e = copyHDGlobals(r.Context(), tx, tid, `
				INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
				SELECT $1::uuid, g.title, g.body_md, g.tags, g.published
				FROM hd_kb_articles g
				WHERE g.tenant_id IS NULL
				  AND NOT EXISTS (SELECT 1 FROM hd_kb_articles x WHERE x.tenant_id=$1::uuid)`)
			if e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{
			Action: "helpdesk.seed_defaults", ObjectType: "tenant", ObjectID: tid,
			Details: map[string]any{
				"force": req.Force, "categories": cats, "sla": sla, "fields": fields, "kb": kb,
			},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "tenant_id": tid, "force": req.Force,
		"categories_inserted": cats, "sla_inserted": sla, "fields_inserted": fields,
		"kb_inserted": kb,
	})
}
