package api

// handlers_helpdesk.go — HelpDesk module: tickets, SLA policies, KB articles,
// broadcasts and chat threads / messages.
// All handlers follow the same tenant-scope + requireAuth pattern used by
// handlers_ops.go, handlers_clients.go etc.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ---------- Tickets ----------

// handleHDTicketList returns a paginated, filtered list of tickets scoped to the
// current tenant context (all tenants for unscoped MSP staff).
func (s *Server) handleHDTicketList(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))   // open|pending|on_hold|resolved|closed|""
	priority := strings.TrimSpace(q.Get("priority")) // low|normal|high|critical|""

	args := []any{}
	where := []string{"1=1"}
	n := 1

	if tid != "" {
		where = append(where, "t.tenant_id=$"+itoa(n)+"::uuid")
		args = append(args, tid)
		n++
	}
	if bid != "" {
		where = append(where, "t.branch_id=$"+itoa(n)+"::uuid")
		args = append(args, bid)
		n++
	}
	if status != "" {
		where = append(where, "t.status=$"+itoa(n))
		args = append(args, status)
		n++
	}
	if priority != "" {
		where = append(where, "t.priority=$"+itoa(n))
		args = append(args, priority)
		n++
	}
	_ = n

	sql := `
		SELECT t.id::text, t.number, t.subject, t.status, t.priority, t.source,
		       t.requester_email, t.created_at, t.updated_at,
		       COALESCE(ten.name,'') AS tenant_name,
		       COALESCE(au.email,'') AS assignee_email,
		       COALESCE(t.assignee_user_id::text,''),
		       COALESCE(t.category_id::text,''),
		       COALESCE(cat.name,'') AS category_name,
		       t.respond_due_at, t.resolve_due_at,
		       COALESCE(sla.name,'') AS sla_name,
		       COALESCE(t.agent_id::text,''),
		       COALESCE(ag.hostname,''),
		       t.csat_score, t.escalation_level
		FROM hd_tickets t
		LEFT JOIN tenants ten ON ten.id = t.tenant_id
		LEFT JOIN users au    ON au.id  = t.assignee_user_id
		LEFT JOIN hd_ticket_categories cat ON cat.id = t.category_id
		LEFT JOIN hd_sla_policies sla ON sla.id = t.sla_policy_id
		LEFT JOIN agents ag ON ag.id = t.agent_id
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY t.created_at DESC LIMIT 200`

	rows, err := s.Store.DB.Query(r.Context(), sql, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, num, subject, status2, prio, source, reqEmail, tenName, assEmail, assID, catID, catName, slaName, agentID, agentHost string
		var createdAt, updatedAt time.Time
		var respondDue, resolveDue *time.Time
		var csatScore *int16
		var escLevel int
		if err := rows.Scan(&id, &num, &subject, &status2, &prio, &source, &reqEmail,
			&createdAt, &updatedAt, &tenName, &assEmail, &assID, &catID, &catName,
			&respondDue, &resolveDue, &slaName, &agentID, &agentHost, &csatScore, &escLevel); err != nil {
			s.internalErr(w, r, err)
			return
		}
		row := map[string]any{
			"id": id, "number": num, "subject": subject, "status": status2, "priority": prio,
			"source": source, "requester_email": reqEmail,
			"created_at": createdAt, "updated_at": updatedAt,
			"tenant_name": tenName, "assignee_email": assEmail,
			"assignee_user_id": assID, "category_id": catID, "category_name": catName,
			"respond_due_at": respondDue, "resolve_due_at": resolveDue,
			"sla_name": slaName, "agent_id": agentID, "agent_hostname": agentHost,
			"escalation_level": escLevel,
		}
		if csatScore != nil {
			row["csat_score"] = int(*csatScore)
		}
		list = append(list, row)
	}
	writeJSON(w, 200, map[string]any{"tickets": nz(list)})
}

// handleHDTicketCreate opens a new HelpDesk ticket for the current tenant scope.
func (s *Server) handleHDTicketCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		Subject        string `json:"subject"`
		Body           string `json:"body"`
		Priority       string `json:"priority"`
		RequesterEmail string `json:"requester_email"`
		SLAPolicyID    string `json:"sla_policy_id"`
		CategoryID     string `json:"category_id"`
		AgentID        string `json:"agent_id"`
	}
	if !decode(w, r, &req) {
		return
	}

	u := current(r).User
	tid, _ := requestScope(r)
	if isClientUser(u) {
		tid, _ = tenantScope(u)
	} else if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}

	subject := cleanText(req.Subject, 255)
	if subject == "" {
		writeErr(w, 400, "bad_subject", "Temat zgłoszenia jest wymagany.")
		return
	}
	body := trunc(strings.TrimSpace(req.Body), 10000)

	prio := strings.TrimSpace(req.Priority)
	validPriorities := map[string]bool{"low": true, "normal": true, "high": true, "critical": true}
	if prio == "" {
		prio = "normal"
	} else if !validPriorities[prio] {
		writeErr(w, 400, "bad_priority", "Priorytet: low, normal, high lub critical.")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.RequesterEmail))
	if email == "" && u != nil {
		email = strings.ToLower(strings.TrimSpace(u.Email))
	}
	slaID := strings.TrimSpace(req.SLAPolicyID)
	if slaID != "" && !reUUID.MatchString(slaID) {
		writeErr(w, 400, "bad_sla", "Nieprawidłowy identyfikator polityki SLA.")
		return
	}
	catID := strings.TrimSpace(req.CategoryID)
	if catID != "" && !reUUID.MatchString(catID) {
		writeErr(w, 400, "bad_category", "Nieprawidłowy identyfikator kategorii.")
		return
	}
	agentID := strings.TrimSpace(req.AgentID)
	if agentID != "" && !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_agent", "Nieprawidłowy identyfikator hosta.")
		return
	}

	var id string
	uid := u.ID
	createdAt := s.now()

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var slaIDPtr *string
		if slaID != "" {
			slaIDPtr = &slaID
		}
		var catIDPtr *string
		if catID != "" {
			catIDPtr = &catID
		}
		var tenIDPtr *string
		if tid != "" {
			tenIDPtr = &tid
		}
		var agentIDPtr *string
		if agentID != "" {
			agentIDPtr = &agentID
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_tickets (tenant_id, subject, body, priority, requester_email, sla_policy_id, category_id, agent_id, source, requester_user_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'portal', $9)
			RETURNING id::text`,
			tenIDPtr, subject, body, prio, email, slaIDPtr, catIDPtr, agentIDPtr, uid,
		).Scan(&id)
		if e == nil && slaID != "" {
			e = applySLADueDates(r.Context(), tx, id, slaID, createdAt)
		}
		return audit.Entry{
			Action: "helpdesk.ticket.create", ObjectType: "hd_ticket", ObjectID: id,
			Details: map[string]any{"subject": subject, "priority": prio, "tenant_id": tid, "agent_id": agentID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleHDTicketGet returns full ticket detail including comment history.
func (s *Server) handleHDTicketGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}

	tid, _ := requestScope(r)

	var ticketID, num, subject, body, status, prio, source, reqEmail, tenName, assEmail, assID, catID, catName, slaName, agentID, agentHost string
	var createdAt, updatedAt time.Time
	var respondDue, resolveDue, csatAt, escalatedAt *time.Time
	var csatScore *int16
	var csatComment string
	var escLevel int

	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT t.id::text, t.number, t.subject, t.body, t.status, t.priority, t.source,
		       t.requester_email, t.created_at, t.updated_at,
		       COALESCE(ten.name,''), COALESCE(au.email,''),
		       COALESCE(t.assignee_user_id::text,''),
		       COALESCE(t.category_id::text,''),
		       COALESCE(cat.name,''),
		       t.respond_due_at, t.resolve_due_at,
		       COALESCE(sla.name,''),
		       COALESCE(t.agent_id::text,''),
		       COALESCE(ag.hostname,''),
		       t.csat_score, COALESCE(t.csat_comment,''), t.csat_at, t.escalation_level, t.escalated_at
		FROM hd_tickets t
		LEFT JOIN tenants ten ON ten.id = t.tenant_id
		LEFT JOIN users au    ON au.id  = t.assignee_user_id
		LEFT JOIN hd_ticket_categories cat ON cat.id = t.category_id
		LEFT JOIN hd_sla_policies sla ON sla.id = t.sla_policy_id
		LEFT JOIN agents ag ON ag.id = t.agent_id
		WHERE t.id=$1::uuid AND ($2='' OR t.tenant_id=$2::uuid)`,
		id, tid,
	).Scan(&ticketID, &num, &subject, &body, &status, &prio, &source, &reqEmail,
		&createdAt, &updatedAt, &tenName, &assEmail, &assID, &catID, &catName,
		&respondDue, &resolveDue, &slaName, &agentID, &agentHost,
		&csatScore, &csatComment, &csatAt, &escLevel, &escalatedAt)

	if err != nil {
		s.txErr(w, r, err)
		return
	}

	// Fetch comment/event history.
	erows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.id, e.kind, e.body, e.time_spent_min, e.created_at, COALESCE(u.email,'')
		FROM hd_ticket_events e
		LEFT JOIN users u ON u.id = e.author_user_id
		WHERE e.ticket_id = $1::uuid
		ORDER BY e.created_at ASC LIMIT 500`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer erows.Close()

	var events []map[string]any
	var timeSpentTotal int
	for erows.Next() {
		var eid int64
		var kind, ebdy, authorEmail string
		var timeSpent int
		var ets time.Time
		if err := erows.Scan(&eid, &kind, &ebdy, &timeSpent, &ets, &authorEmail); err != nil {
			s.internalErr(w, r, err)
			return
		}
		timeSpentTotal += timeSpent
		events = append(events, map[string]any{
			"id": eid, "kind": kind, "body": ebdy,
			"time_spent_min": timeSpent, "created_at": ets, "author_email": authorEmail,
		})
	}

	out := map[string]any{
		"id": ticketID, "number": num, "subject": subject, "body": body,
		"status": status, "priority": prio, "source": source, "requester_email": reqEmail,
		"created_at": createdAt, "updated_at": updatedAt,
		"tenant_name": tenName, "assignee_email": assEmail,
		"assignee_user_id": assID, "category_id": catID, "category_name": catName,
		"respond_due_at": respondDue, "resolve_due_at": resolveDue,
		"sla_name": slaName, "agent_id": agentID, "agent_hostname": agentHost,
		"time_spent_total_min": timeSpentTotal,
		"escalation_level":     escLevel,
		"escalated_at":         escalatedAt,
		"csat_comment":         csatComment,
		"csat_at":              csatAt,
		"events":               nz(events),
	}
	if csatScore != nil {
		out["csat_score"] = int(*csatScore)
	}
	writeJSON(w, 200, out)
}

// handleHDTicketPatch updates a ticket's status, priority, assignee, category, or adds a comment.
func (s *Server) handleHDTicketPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	var req struct {
		Status         *string `json:"status"`
		Priority       *string `json:"priority"`
		AssigneeUserID *string `json:"assignee_user_id"`
		CategoryID     *string `json:"category_id"`
		AgentID        *string `json:"agent_id"`
		Comment        string  `json:"comment"`
		TimeSpentMin   *int    `json:"time_spent_min"`
	}
	if !decode(w, r, &req) {
		return
	}

	tid, _ := requestScope(r)
	u := current(r).User
	uid := u.ID
	clientUser := isClientUser(u)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var requesterID, ticketTenant string
		if err := tx.QueryRow(r.Context(),
			`SELECT COALESCE(requester_user_id::text,''), COALESCE(tenant_id::text,'')
			 FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
			id, tid).Scan(&requesterID, &ticketTenant); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return audit.Entry{}, store_ErrNotFound()
			}
			return audit.Entry{}, err
		}
		if clientUser {
			if requesterID == "" || requesterID != uid {
				return audit.Entry{}, userErr{403, "forbidden", "Możesz aktualizować tylko własne zgłoszenia."}
			}
			if req.Status != nil || req.Priority != nil || req.AssigneeUserID != nil || req.CategoryID != nil || req.AgentID != nil {
				return audit.Entry{}, userErr{403, "forbidden", "Konto klienta może dodać tylko komentarz."}
			}
			if req.TimeSpentMin != nil {
				return audit.Entry{}, userErr{403, "forbidden", "Konto klienta nie może logować czasu."}
			}
		}

		if req.Status != nil {
			valid := map[string]bool{"open": true, "pending": true, "on_hold": true, "resolved": true, "closed": true}
			if !valid[*req.Status] {
				return audit.Entry{}, userErr{400, "bad_status", "Status: open, pending, on_hold, resolved lub closed."}
			}
			if _, err := tx.Exec(r.Context(),
				`UPDATE hd_tickets SET status=$2, updated_at=now(),
				  resolved_at = CASE WHEN $2 IN ('resolved','closed') AND resolved_at IS NULL THEN now() ELSE resolved_at END
				  WHERE id=$1::uuid`, id, *req.Status); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Priority != nil {
			valid := map[string]bool{"low": true, "normal": true, "high": true, "critical": true}
			if !valid[*req.Priority] {
				return audit.Entry{}, userErr{400, "bad_priority", "Priorytet: low, normal, high lub critical."}
			}
			if _, err := tx.Exec(r.Context(),
				`UPDATE hd_tickets SET priority=$2, updated_at=now() WHERE id=$1::uuid`, id, *req.Priority); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.AssigneeUserID != nil {
			raw := strings.TrimSpace(*req.AssigneeUserID)
			if raw == "" {
				if _, err := tx.Exec(r.Context(),
					`UPDATE hd_tickets SET assignee_user_id=NULL, updated_at=now() WHERE id=$1::uuid`, id); err != nil {
					return audit.Entry{}, err
				}
			} else if !reUUID.MatchString(raw) {
				return audit.Entry{}, userErr{400, "bad_assignee", "Nieprawidłowy identyfikator operatora."}
			} else {
				assignTo := raw
				var subID string
				_ = tx.QueryRow(r.Context(), `
					SELECT substitute_user_id::text FROM hd_ticket_substitutions
					WHERE user_id=$1::uuid
					  AND starts_at <= now()
					  AND (ends_at IS NULL OR ends_at >= now())
					  AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)
					ORDER BY starts_at DESC LIMIT 1`, raw, tid).Scan(&subID)
				if reUUID.MatchString(subID) {
					assignTo = subID
				}
				if _, err := tx.Exec(r.Context(),
					`UPDATE hd_tickets SET assignee_user_id=$2::uuid, updated_at=now() WHERE id=$1::uuid`, id, assignTo); err != nil {
					return audit.Entry{}, err
				}
				if assignTo != raw {
					note := "Auto-assign via substitution: " + raw + " → " + assignTo
					_, _ = tx.Exec(r.Context(),
						`INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body) VALUES ($1::uuid, $2::uuid, 'system', $3)`,
						id, uid, note)
				}
			}
		}
		if req.CategoryID != nil {
			raw := strings.TrimSpace(*req.CategoryID)
			if raw == "" {
				if _, err := tx.Exec(r.Context(),
					`UPDATE hd_tickets SET category_id=NULL, updated_at=now() WHERE id=$1::uuid`, id); err != nil {
					return audit.Entry{}, err
				}
			} else if !reUUID.MatchString(raw) {
				return audit.Entry{}, userErr{400, "bad_category", "Nieprawidłowy identyfikator kategorii."}
			} else if _, err := tx.Exec(r.Context(),
				`UPDATE hd_tickets SET category_id=$2::uuid, updated_at=now() WHERE id=$1::uuid`, id, raw); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.AgentID != nil {
			raw := strings.TrimSpace(*req.AgentID)
			if raw == "" {
				if _, err := tx.Exec(r.Context(),
					`UPDATE hd_tickets SET agent_id=NULL, updated_at=now() WHERE id=$1::uuid`, id); err != nil {
					return audit.Entry{}, err
				}
			} else if !reUUID.MatchString(raw) {
				return audit.Entry{}, userErr{400, "bad_agent", "Nieprawidłowy identyfikator hosta."}
			} else {
				ok, aerr := agentBelongsToTicketTenant(r.Context(), tx, raw, ticketTenant)
				if aerr != nil {
					return audit.Entry{}, aerr
				}
				if !ok {
					return audit.Entry{}, userErr{400, "bad_agent", "Host nie należy do klienta zgłoszenia."}
				}
				if _, err := tx.Exec(r.Context(),
					`UPDATE hd_tickets SET agent_id=$2::uuid, updated_at=now() WHERE id=$1::uuid`, id, raw); err != nil {
					return audit.Entry{}, err
				}
			}
		}
		// Add optional comment/event entry (with optional time spent).
		comment := trunc(strings.TrimSpace(req.Comment), 10000)
		mins := 0
		if req.TimeSpentMin != nil && *req.TimeSpentMin > 0 {
			mins = clampHDTimeSpentMin(*req.TimeSpentMin)
		}
		operatorComment := comment != "" && !clientUser && auth.HasRole(u.Role, auth.RoleOperator)
		if comment != "" || mins > 0 {
			body := comment
			if body == "" && mins > 0 {
				body = "Czas pracy"
			}
			if _, err := tx.Exec(r.Context(),
				`INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body, time_spent_min) VALUES ($1::uuid, $2::uuid, 'comment', $3, $4)`,
				id, uid, body, mins); err != nil {
				return audit.Entry{}, err
			}
			if operatorComment {
				_, _ = tx.Exec(r.Context(), `
					UPDATE hd_tickets SET first_response_at=now(), updated_at=now()
					WHERE id=$1::uuid AND first_response_at IS NULL`, id)
			}
		}
		return audit.Entry{
			Action: "helpdesk.ticket.patch", ObjectType: "hd_ticket", ObjectID: id,
			Details: map[string]any{
				"status": req.Status, "priority": req.Priority, "has_comment": comment != "",
				"assignee_user_id": req.AssigneeUserID, "category_id": req.CategoryID,
				"agent_id": req.AgentID, "time_spent_min": mins,
			},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- SLA policies ----------

// handleHDSLAList returns all SLA policies in tenant scope.
func (s *Server) handleHDSLAList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, priority,
		       respond_minutes, resolve_minutes, business_hours, created_at
		FROM hd_sla_policies
		WHERE ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)
		ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END, name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, tenID, name, prio string
		var respondMin, resolveMin int
		var bizHours []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &tenID, &name, &prio, &respondMin, &resolveMin, &bizHours, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "name": name, "priority": prio,
			"respond_minutes": respondMin, "resolve_minutes": resolveMin,
			"business_hours": string(bizHours), "created_at": createdAt,
		})
	}
	writeJSON(w, 200, map[string]any{"sla_policies": nz(list)})
}

// handleHDSLACreate creates a new SLA policy.
func (s *Server) handleHDSLACreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string          `json:"tenant_id"`
		Name           string          `json:"name"`
		Priority       string          `json:"priority"`
		RespondMinutes int             `json:"respond_minutes"`
		ResolveMinutes int             `json:"resolve_minutes"`
		BusinessHours  json.RawMessage `json:"business_hours"`
	}
	if !decode(w, r, &req) {
		return
	}

	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}

	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa polityki SLA jest wymagana.")
		return
	}
	prio := strings.TrimSpace(req.Priority)
	if prio == "" {
		prio = "normal"
	}
	resp := req.RespondMinutes
	if resp <= 0 {
		resp = 60
	}
	res := req.ResolveMinutes
	if res <= 0 {
		res = 480
	}
	bhJSON := BusinessHoursJSON(req.BusinessHours)

	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenIDPtr *string
		if tid != "" {
			tenIDPtr = &tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_sla_policies (tenant_id, name, priority, respond_minutes, resolve_minutes, business_hours)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb) RETURNING id::text`,
			tenIDPtr, name, prio, resp, res, bhJSON,
		).Scan(&id)
		return audit.Entry{
			Action: "helpdesk.sla.create", ObjectType: "hd_sla_policy", ObjectID: id,
			Details: map[string]any{"name": name, "respond_minutes": resp, "resolve_minutes": res},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleHDSLAPatch updates an SLA policy (minutes, priority, business hours).
func (s *Server) handleHDSLAPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono polityki SLA.")
		return
	}
	var req struct {
		Name           *string         `json:"name"`
		Priority       *string         `json:"priority"`
		RespondMinutes *int            `json:"respond_minutes"`
		ResolveMinutes *int            `json:"resolve_minutes"`
		BusinessHours  json.RawMessage `json:"business_hours"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	var exists bool
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT EXISTS(SELECT 1 FROM hd_sla_policies WHERE id=$1::uuid
			AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid))`, id, tid).Scan(&exists)
	if !exists {
		writeErr(w, 404, "not_found", "Nie znaleziono polityki SLA.")
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.Name != nil {
			n := cleanText(*req.Name, 120)
			if n == "" {
				return audit.Entry{}, userErr{400, "bad_name", "Nazwa polityki SLA jest wymagana."}
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_sla_policies SET name=$2 WHERE id=$1::uuid`, id, n); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Priority != nil {
			p := strings.TrimSpace(*req.Priority)
			if p == "" {
				p = "normal"
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_sla_policies SET priority=$2 WHERE id=$1::uuid`, id, p); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.RespondMinutes != nil {
			v := *req.RespondMinutes
			if v <= 0 {
				v = 60
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_sla_policies SET respond_minutes=$2 WHERE id=$1::uuid`, id, v); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.ResolveMinutes != nil {
			v := *req.ResolveMinutes
			if v <= 0 {
				v = 480
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_sla_policies SET resolve_minutes=$2 WHERE id=$1::uuid`, id, v); e != nil {
				return audit.Entry{}, e
			}
		}
		if len(req.BusinessHours) > 0 && string(req.BusinessHours) != "null" {
			bh := BusinessHoursJSON(req.BusinessHours)
			if _, e := tx.Exec(r.Context(), `UPDATE hd_sla_policies SET business_hours=$2::jsonb WHERE id=$1::uuid`, id, bh); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "helpdesk.sla.patch", ObjectType: "hd_sla_policy", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// ---------- Knowledge Base articles ----------

// handleHDKBList returns KB articles scoped to the tenant.
func (s *Server) handleHDKBList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	onlyPublished := r.URL.Query().Get("published") != "0" // default: published only
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	catID := strings.TrimSpace(r.URL.Query().Get("category_id"))

	args := []any{tid}
	where := "($1='' OR a.tenant_id=$1::uuid)"
	if onlyPublished {
		where += " AND a.published = true"
	}
	if catID != "" && reUUID.MatchString(catID) {
		args = append(args, catID)
		where += ` AND a.category_id=$` + itoa(len(args)) + `::uuid`
	}
	if q != "" {
		args = append(args, q)
		n := len(args)
		where += ` AND (a.title ILIKE '%'||$` + itoa(n) + `||'%'
			OR a.body_md ILIKE '%'||$` + itoa(n) + `||'%'
			OR EXISTS (SELECT 1 FROM unnest(COALESCE(a.tags, ARRAY[]::text[])) t WHERE t ILIKE '%'||$` + itoa(n) + `||'%'))`
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, COALESCE(a.tenant_id::text,''), a.title, a.tags, a.published,
		       COALESCE(a.category_id::text,''), COALESCE(c.name,''),
		       a.created_at, a.updated_at,
		       COALESCE((SELECT COUNT(*) FROM hd_kb_ratings r WHERE r.article_id=a.id AND r.helpful),0),
		       COALESCE((SELECT COUNT(*) FROM hd_kb_ratings r WHERE r.article_id=a.id AND NOT r.helpful),0)
		FROM hd_kb_articles a
		LEFT JOIN hd_kb_categories c ON c.id=a.category_id
		WHERE `+where+`
		ORDER BY a.updated_at DESC LIMIT 500`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, tenID, title, cat, catName string
		var tags []string
		var published bool
		var createdAt, updatedAt time.Time
		var yes, no int
		if err := rows.Scan(&id, &tenID, &title, &tags, &published, &cat, &catName, &createdAt, &updatedAt, &yes, &no); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "title": title, "tags": tags,
			"published": published, "category_id": cat, "category_name": catName,
			"helpful_yes": yes, "helpful_no": no,
			"created_at": createdAt, "updated_at": updatedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"articles": nz(list), "q": q})
}

// handleHDKBGet returns a single KB article including its Markdown body.
func (s *Server) handleHDKBGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono artykułu.")
		return
	}
	tid, _ := requestScope(r)

	var artID, tenID, title, bodyMD, cat, catName string
	var tags []string
	var published bool
	var createdAt, updatedAt time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT a.id::text, COALESCE(a.tenant_id::text,''), a.title, a.body_md, a.tags, a.published,
		       COALESCE(a.category_id::text,''), COALESCE(c.name,''), a.created_at, a.updated_at
		FROM hd_kb_articles a
		LEFT JOIN hd_kb_categories c ON c.id=a.category_id
		WHERE a.id=$1::uuid AND ($2='' OR a.tenant_id=$2::uuid)`,
		id, tid,
	).Scan(&artID, &tenID, &title, &bodyMD, &tags, &published, &cat, &catName, &createdAt, &updatedAt)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	yes, no := s.kbRatingCounts(r, artID)
	writeJSON(w, 200, map[string]any{
		"id": artID, "tenant_id": tenID, "title": title, "body_md": bodyMD,
		"tags": tags, "published": published, "category_id": cat, "category_name": catName,
		"helpful_yes": yes, "helpful_no": no,
		"created_at": createdAt, "updated_at": updatedAt,
	})
}

// handleHDKBCreate creates a new KB article (draft by default).
func (s *Server) handleHDKBCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID   string   `json:"tenant_id"`
		Title      string   `json:"title"`
		BodyMD     string   `json:"body_md"`
		Tags       []string `json:"tags"`
		Published  bool     `json:"published"`
		CategoryID string   `json:"category_id"`
	}
	if !decode(w, r, &req) {
		return
	}

	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}

	title := cleanText(req.Title, 255)
	if title == "" {
		writeErr(w, 400, "bad_title", "Tytuł artykułu jest wymagany.")
		return
	}
	body := trunc(strings.TrimSpace(req.BodyMD), 100000)
	tags := req.Tags
	if tags == nil {
		tags = []string{}
	}
	catID := strings.TrimSpace(req.CategoryID)
	if catID != "" && !reUUID.MatchString(catID) {
		writeErr(w, 400, "bad_category", "Nieprawidłowa kategoria KB.")
		return
	}

	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenIDPtr *string
		if tid != "" {
			tenIDPtr = &tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published, category_id)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6,'')::uuid) RETURNING id::text`,
			tenIDPtr, title, body, tags, req.Published, catID,
		).Scan(&id)
		return audit.Entry{
			Action: "helpdesk.kb.create", ObjectType: "hd_kb_article", ObjectID: id,
			Details: map[string]any{"title": title, "published": req.Published, "category_id": catID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleHDKBPatch updates a KB article's title, body or published flag.
func (s *Server) handleHDKBPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono artykułu.")
		return
	}
	var req struct {
		Title      *string  `json:"title"`
		BodyMD     *string  `json:"body_md"`
		Tags       []string `json:"tags"`
		Published  *bool    `json:"published"`
		CategoryID *string  `json:"category_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var exists bool
		if err := tx.QueryRow(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM hd_kb_articles WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid))`,
			id, tid).Scan(&exists); err != nil {
			return audit.Entry{}, err
		}
		if !exists {
			return audit.Entry{}, store_ErrNotFound()
		}
		if req.Title != nil {
			t := cleanText(*req.Title, 255)
			if t == "" {
				return audit.Entry{}, userErr{400, "bad_title", "Tytuł nie może być pusty."}
			}
			if _, err := tx.Exec(r.Context(), `UPDATE hd_kb_articles SET title=$2, updated_at=now() WHERE id=$1::uuid`, id, t); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.BodyMD != nil {
			b := trunc(strings.TrimSpace(*req.BodyMD), 100000)
			if _, err := tx.Exec(r.Context(), `UPDATE hd_kb_articles SET body_md=$2, updated_at=now() WHERE id=$1::uuid`, id, b); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Tags != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE hd_kb_articles SET tags=$2, updated_at=now() WHERE id=$1::uuid`, id, req.Tags); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Published != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE hd_kb_articles SET published=$2, updated_at=now() WHERE id=$1::uuid`, id, *req.Published); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.CategoryID != nil {
			cat := strings.TrimSpace(*req.CategoryID)
			if cat != "" && !reUUID.MatchString(cat) {
				return audit.Entry{}, userErr{400, "bad_category", "Nieprawidłowa kategoria KB."}
			}
			if _, err := tx.Exec(r.Context(), `UPDATE hd_kb_articles SET category_id=NULLIF($2,'')::uuid, updated_at=now() WHERE id=$1::uuid`, id, cat); err != nil {
				return audit.Entry{}, err
			}
		}
		return audit.Entry{
			Action: "helpdesk.kb.patch", ObjectType: "hd_kb_article", ObjectID: id,
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleHDKBDelete removes a KB article permanently.
func (s *Server) handleHDKBDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono artykułu.")
		return
	}
	tid, _ := requestScope(r)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(),
			`DELETE FROM hd_kb_articles WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
			id, tid)
		if err == nil && tag.RowsAffected() == 0 {
			err = store_ErrNotFound()
		}
		return audit.Entry{
			Action: "helpdesk.kb.delete", ObjectType: "hd_kb_article", ObjectID: id,
		}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- Broadcasts ----------

// handleHDBroadcastCreate sends a new broadcast to agents in tenant scope.
func (s *Server) handleHDBroadcastCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID   string `json:"tenant_id"`
		Message    string `json:"message"`
		RequireAck bool   `json:"require_ack"`
	}
	if !decode(w, r, &req) {
		return
	}

	tid, ok := requireRequestTenant(w, r, req.TenantID)
	if !ok {
		return
	}

	msg := trunc(strings.TrimSpace(req.Message), 2000)
	if msg == "" {
		writeErr(w, 400, "bad_message", "Treść komunikatu jest wymagana.")
		return
	}

	uid := current(r).User.ID
	var id string
	var enqueued int
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenIDPtr *string
		if tid != "" {
			tenIDPtr = &tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_broadcasts (tenant_id, message, require_ack, created_by)
			VALUES ($1, $2, $3, $4) RETURNING id::text`,
			tenIDPtr, msg, req.RequireAck, uid,
		).Scan(&id)
		if e != nil {
			return audit.Entry{}, e
		}
		if s.CmdSigner != nil {
			rows, qerr := tx.Query(r.Context(), `
				SELECT id::text FROM agents
				WHERE status <> 'revoked' AND ($1='' OR tenant_id=$1::uuid)`,
				tid)
			if qerr != nil {
				return audit.Entry{}, qerr
			}
			defer rows.Close()
			payload := map[string]any{
				"text":        msg,
				"id":          id,
				"require_ack": req.RequireAck,
			}
			for rows.Next() {
				var agentID string
				if err := rows.Scan(&agentID); err != nil {
					return audit.Entry{}, err
				}
				if _, err := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "hd_message",
					payload, 48*time.Hour, &uid, &uid); err != nil {
					return audit.Entry{}, err
				}
				enqueued++
			}
		}
		return audit.Entry{
			Action: "helpdesk.broadcast.create", ObjectType: "hd_broadcast", ObjectID: id,
			Details: map[string]any{"tenant_id": tid, "require_ack": req.RequireAck, "commands_enqueued": enqueued},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "commands_enqueued": enqueued})
}

// handleHDBroadcastList returns broadcasts scoped to the current tenant.
func (s *Server) handleHDBroadcastList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT b.id::text, COALESCE(b.tenant_id::text,''), b.message, b.require_ack,
		       b.created_at, COALESCE(u.email,''),
		       (SELECT count(*)::int FROM hd_broadcast_acks ack WHERE ack.broadcast_id = b.id) AS ack_count,
		       (SELECT count(*)::int FROM hd_broadcast_deliveries d WHERE d.broadcast_id = b.id) AS delivered_count,
		       (SELECT count(*)::int FROM agents ag
		         WHERE ag.status <> 'revoked'
		           AND ag.tenant_id IS NOT DISTINCT FROM b.tenant_id) AS target_count
		FROM hd_broadcasts b
		LEFT JOIN users u ON u.id = b.created_by
		WHERE ($1='' OR b.tenant_id=$1::uuid)
		ORDER BY b.created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, tenID, msg, creatorEmail string
		var requireAck bool
		var createdAt time.Time
		var ackCount, deliveredCount, targetCount int
		if err := rows.Scan(&id, &tenID, &msg, &requireAck, &createdAt, &creatorEmail, &ackCount, &deliveredCount, &targetCount); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "message": msg, "require_ack": requireAck,
			"created_at": createdAt, "creator_email": creatorEmail,
			"ack_count": ackCount, "delivered_count": deliveredCount, "target_count": targetCount,
		})
	}
	writeJSON(w, 200, map[string]any{"broadcasts": nz(list)})
}

// handleHDBroadcastAck records a manual read receipt for a given agent (operator/testing).
func (s *Server) handleHDBroadcastAck(w http.ResponseWriter, r *http.Request) {
	bcastID := chi.URLParam(r, "id")
	if !reUUID.MatchString(bcastID) {
		writeErr(w, 404, "not_found", "Nie znaleziono komunikatu.")
		return
	}
	var req struct {
		AgentID        string `json:"agent_id"`
		WindowsAccount string `json:"windows_account"`
	}
	if !decode(w, r, &req) {
		return
	}

	tid, _ := requestScope(r)
	agentID := strings.TrimSpace(req.AgentID)
	if !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_agent", "Pole agent_id (UUID) jest wymagane.")
		return
	}
	winAcct := cleanText(strings.TrimSpace(req.WindowsAccount), 128)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var exists bool
		if err := tx.QueryRow(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM hd_broadcasts WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid))`,
			bcastID, tid).Scan(&exists); err != nil {
			return audit.Entry{}, err
		}
		if !exists {
			return audit.Entry{}, store_ErrNotFound()
		}
		var agentOK bool
		if err := tx.QueryRow(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid))`,
			agentID, tid).Scan(&agentOK); err != nil {
			return audit.Entry{}, err
		}
		if !agentOK {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono agenta w zakresie klienta."}
		}
		_, e := tx.Exec(r.Context(), `
			INSERT INTO hd_broadcast_acks (broadcast_id, agent_id, ack_at, windows_account)
			VALUES ($1::uuid, $2::uuid, now(), NULLIF($3,''))
			ON CONFLICT (broadcast_id, agent_id) DO UPDATE
			  SET ack_at=now(), windows_account=COALESCE(NULLIF(EXCLUDED.windows_account,''), hd_broadcast_acks.windows_account)`,
			bcastID, agentID, winAcct)
		return audit.Entry{
			Action: "helpdesk.broadcast.ack", ObjectType: "hd_broadcast", ObjectID: bcastID,
			Details: map[string]any{"agent_id": agentID, "windows_account": winAcct},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- Chat threads ----------

// handleHDChatList returns chat threads scoped to the current tenant.
func (s *Server) handleHDChatList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT t.id::text, COALESCE(t.tenant_id::text,''), t.subject, t.status,
		       t.created_at,
		       (SELECT count(*) FROM hd_chat_messages m WHERE m.thread_id = t.id)::int AS msg_count
		FROM hd_chat_threads t
		WHERE ($1='' OR t.tenant_id=$1::uuid)
		ORDER BY t.created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var id, tenID, subject, status string
		var createdAt time.Time
		var msgCount int
		if err := rows.Scan(&id, &tenID, &subject, &status, &createdAt, &msgCount); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "subject": subject, "status": status,
			"created_at": createdAt, "message_count": msgCount,
		})
	}
	writeJSON(w, 200, map[string]any{"threads": nz(list)})
}

// handleHDChatCreate opens a new chat thread in tenant scope.
func (s *Server) handleHDChatCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Subject  string `json:"subject"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	subject := cleanText(req.Subject, 255)

	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenIDPtr *string
		if tid != "" {
			tenIDPtr = &tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_chat_threads (tenant_id, subject, status)
			VALUES ($1, $2, 'open') RETURNING id::text`,
			tenIDPtr, subject,
		).Scan(&id)
		return audit.Entry{
			Action: "helpdesk.chat.create", ObjectType: "hd_chat_thread", ObjectID: id,
			Details: map[string]any{"subject": subject, "tenant_id": tid},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleHDChatMessages returns messages for one chat thread (tenant-scoped).
func (s *Server) handleHDChatMessages(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if !reUUID.MatchString(threadID) {
		writeErr(w, 404, "not_found", "Nie znaleziono wątku.")
		return
	}
	tid, _ := requestScope(r)
	var subject, status, tenID string
	var threadCreated time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT subject, status, COALESCE(tenant_id::text,''), created_at
		FROM hd_chat_threads
		WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
		threadID, tid).Scan(&subject, &status, &tenID, &threadCreated)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT m.id, m.author_role, COALESCE(u.email,''), m.body, m.created_at
		FROM hd_chat_messages m
		LEFT JOIN users u ON u.id = m.author_user_id
		WHERE m.thread_id=$1::uuid
		ORDER BY m.created_at ASC LIMIT 500`, threadID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var role, authorEmail, body string
		var at time.Time
		if rows.Scan(&id, &role, &authorEmail, &body, &at) != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "author_role": role, "author_email": authorEmail,
			"body": body, "created_at": at,
		})
	}
	writeJSON(w, 200, map[string]any{
		"thread_id": threadID, "subject": subject, "status": status,
		"tenant_id": tenID, "created_at": threadCreated, "messages": nz(list),
	})
}

// handleHDChatPost adds a new message to a chat thread.
func (s *Server) handleHDChatPost(w http.ResponseWriter, r *http.Request) {
	threadID := chi.URLParam(r, "id")
	if !reUUID.MatchString(threadID) {
		writeErr(w, 404, "not_found", "Nie znaleziono wątku.")
		return
	}
	var req struct {
		Body       string `json:"body"`
		AuthorRole string `json:"author_role"` // "user" or "agent"
	}
	if !decode(w, r, &req) {
		return
	}

	body := trunc(strings.TrimSpace(req.Body), 10000)
	if body == "" {
		writeErr(w, 400, "bad_body", "Treść wiadomości jest wymagana.")
		return
	}

	role := strings.TrimSpace(req.AuthorRole)
	if role != "agent" {
		role = "user"
	}

	tid, _ := requestScope(r)
	uid := current(r).User.ID

	var msgID int64
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		// Verify thread is in scope.
		var exists bool
		if err := tx.QueryRow(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM hd_chat_threads WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid))`,
			threadID, tid).Scan(&exists); err != nil {
			return audit.Entry{}, err
		}
		if !exists {
			return audit.Entry{}, store_ErrNotFound()
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_chat_messages (thread_id, author_role, author_user_id, body)
			VALUES ($1::uuid, $2, $3::uuid, $4) RETURNING id`,
			threadID, role, uid, body,
		).Scan(&msgID)
		return audit.Entry{
			Action: "helpdesk.chat.post", ObjectType: "hd_chat_thread", ObjectID: threadID,
			Details: map[string]any{"role": role},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": msgID})
}

// ---------- helper: redirect store.ErrNotFound without import cycle ----------

// store_ErrNotFound wraps store.ErrNotFound reference via the existing txErr path.
// We use userErr{404,...} directly to avoid importing store twice — the actual
// ErrNotFound sentinel is handled by txErr.
func store_ErrNotFound() error {
	// Return a sentinel value that txErr already knows how to handle.
	// Using userErr with 404 is equivalent and avoids a cross-package sentinel import loop.
	return userErr{404, "not_found", "Nie znaleziono."}
}

// itoa is a local int-to-string helper for SQL placeholder numbering.
func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

// ---------- Ticket file attachments ----------

func (s *Server) handleHDTicketAttachmentList(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	var exists bool
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&exists)
	if !exists {
		writeErr(w, 404, "not_found", "Nie znaleziono ticketa.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, filename, content_type, size_bytes, created_at
		FROM hd_ticket_attachments WHERE ticket_id=$1::uuid ORDER BY created_at`, ticketID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, filename, ct string
		var size int64
		var createdAt time.Time
		if rows.Scan(&id, &filename, &ct, &size, &createdAt) == nil {
			list = append(list, map[string]any{"id": id, "filename": filename, "content_type": ct, "size_bytes": size, "created_at": createdAt})
		}
	}
	writeJSON(w, 200, map[string]any{"attachments": nz(list)})
}

func (s *Server) handleHDTicketAttachmentUpload(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	var exists bool
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&exists)
	if !exists {
		writeErr(w, 404, "not_found", "Nie znaleziono ticketa.")
		return
	}
	const maxUpload = 20 << 20
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		writeErr(w, 400, "bad_form", "Błąd formularza.")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "bad_file", "Plik jest wymagany.")
		return
	}
	defer file.Close()

	uploadDir := s.hdAttachmentDir()
	if err := os.MkdirAll(uploadDir, 0750); err != nil {
		s.internalErr(w, r, err)
		return
	}
	safeFilename := filepath.Base(filepath.Clean(header.Filename))
	if safeFilename == "." || safeFilename == "/" {
		safeFilename = "attachment"
	}
	storagePath := filepath.Join(uploadDir, "ticket_"+ticketID+"_"+fmt.Sprintf("%d", time.Now().UnixNano())+"_"+safeFilename)
	out, err := os.Create(storagePath)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	written, err := io.Copy(out, io.LimitReader(file, maxUpload))
	out.Close()
	if err != nil {
		os.Remove(storagePath)
		s.internalErr(w, r, err)
		return
	}
	ct := header.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	var attID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_ticket_attachments (ticket_id, filename, content_type, size_bytes, storage_path, uploaded_by)
			VALUES ($1::uuid, $2, $3, $4, $5, NULLIF($6,'')::uuid) RETURNING id::text`,
			ticketID, safeFilename, ct, written, storagePath, current(r).User.ID).Scan(&attID)
		return audit.Entry{Action: "helpdesk.ticket_attach", ObjectType: "hd_ticket_attachment", ObjectID: attID}, e
	})
	if err != nil {
		os.Remove(storagePath)
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": attID, "filename": safeFilename, "size_bytes": written})
}

func (s *Server) handleHDTicketAttachmentDownload(w http.ResponseWriter, r *http.Request) {
	attID := chi.URLParam(r, "attID")
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(attID) || !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	var filename, ct, storagePath string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT a.filename, a.content_type, a.storage_path
		FROM hd_ticket_attachments a
		JOIN hd_tickets t ON t.id=a.ticket_id
		WHERE a.id=$1::uuid AND a.ticket_id=$2::uuid AND ($3='' OR t.tenant_id=$3::uuid)`,
		attID, ticketID, tid).Scan(&filename, &ct, &storagePath)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono pliku.")
		return
	}
	f, err := os.Open(storagePath)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+strings.ReplaceAll(filename, "\"", "")+"\"")
	io.Copy(w, f)
}

func (s *Server) hdAttachmentDir() string {
	if s.Cfg != nil && s.Cfg.UploadDir != "" {
		return filepath.Join(s.Cfg.UploadDir, "hd-attachments")
	}
	return filepath.Join(os.TempDir(), "arnet-hd-attachments")
}
