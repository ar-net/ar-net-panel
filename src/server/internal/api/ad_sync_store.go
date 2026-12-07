package api

import (
	"context"
	"fmt"
	"strings"

	"github.com/ar-net/ar-net-panel/server/internal/adldap"
	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
)

type adConnectorRow struct {
	TenantID  string
	Name      string
	Host      string
	Port      int
	UseTLS    bool
	BindDN    string
	BaseDN    string
	SecretEnc []byte
	Enabled   bool
}

func (s *Server) loadADConnector(ctx context.Context, id, scopeTenant string) (*adConnectorRow, error) {
	var row adConnectorRow
	err := s.Store.DB.QueryRow(ctx, `
		SELECT tenant_id::text, name, host, port, use_tls, bind_dn, base_dn, secret_enc, enabled
		FROM ad_connectors
		WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
		id, scopeTenant,
	).Scan(&row.TenantID, &row.Name, &row.Host, &row.Port, &row.UseTLS,
		&row.BindDN, &row.BaseDN, &row.SecretEnc, &row.Enabled)
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Server) persistADSync(ctx context.Context, connectorID, tenantID string, users []adldap.SyncUser, groups []adldap.SyncGroup) (adldap.SyncResult, error) {
	var res adldap.SyncResult
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx)

	userIDByDN := make(map[string]string, len(users))
	for _, u := range users {
		guid := strings.TrimSpace(u.ObjectGUID)
		if guid == "" {
			continue
		}
		raw, _ := adldap.RawJSON(u.Raw)
		var id string
		err := tx.QueryRow(ctx, `
			INSERT INTO ad_users (connector_id, tenant_id, object_guid, sam, upn, display_name, dn, enabled, raw)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb)
			ON CONFLICT (connector_id, object_guid) DO UPDATE SET
			  sam=EXCLUDED.sam, upn=EXCLUDED.upn, display_name=EXCLUDED.display_name,
			  dn=EXCLUDED.dn, enabled=EXCLUDED.enabled, raw=EXCLUDED.raw
			RETURNING id::text`,
			connectorID, tenantID, guid, u.SAM, u.UPN, u.DisplayName, u.DN, u.Enabled, raw,
		).Scan(&id)
		if err != nil {
			return res, err
		}
		res.Users++
		if dn := strings.ToLower(strings.TrimSpace(u.DN)); dn != "" {
			userIDByDN[dn] = id
		}
	}

	groupIDByDN := make(map[string]string, len(groups))
	for _, g := range groups {
		guid := strings.TrimSpace(g.ObjectGUID)
		if guid == "" {
			continue
		}
		var id string
		err := tx.QueryRow(ctx, `
			INSERT INTO ad_groups (connector_id, tenant_id, object_guid, name, dn)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5)
			ON CONFLICT (connector_id, object_guid) DO UPDATE SET
			  name=EXCLUDED.name, dn=EXCLUDED.dn
			RETURNING id::text`,
			connectorID, tenantID, guid, g.Name, g.DN,
		).Scan(&id)
		if err != nil {
			return res, err
		}
		res.Groups++
		if dn := strings.ToLower(strings.TrimSpace(g.DN)); dn != "" {
			groupIDByDN[dn] = id
		}
	}

	// Refresh group memberships from LDAP member attributes.
	if _, err := tx.Exec(ctx, `
		DELETE FROM ad_group_members
		WHERE group_id IN (SELECT id FROM ad_groups WHERE connector_id=$1::uuid)`, connectorID); err != nil {
		return res, err
	}
	for _, g := range groups {
		gid := groupIDByDN[strings.ToLower(strings.TrimSpace(g.DN))]
		if gid == "" {
			continue
		}
		seenUser := make(map[string]struct{})
		for _, memberDN := range g.MemberDNs {
			uid := userIDByDN[strings.ToLower(strings.TrimSpace(memberDN))]
			if uid == "" {
				continue
			}
			if _, ok := seenUser[uid]; ok {
				continue
			}
			seenUser[uid] = struct{}{}
			ct, err := tx.Exec(ctx, `
				INSERT INTO ad_group_members (group_id, user_id) VALUES ($1::uuid, $2::uuid)
				ON CONFLICT DO NOTHING`, gid, uid)
			if err != nil {
				return res, err
			}
			res.Membership += int(ct.RowsAffected())
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	return res, nil
}

func (s *Server) setADConnectorSyncOK(ctx context.Context, id string) {
	_, _ = s.Store.DB.Exec(ctx, `
		UPDATE ad_connectors SET last_sync_at=now(), last_error='' WHERE id=$1::uuid`, id)
}

func (s *Server) setADConnectorSyncErr(ctx context.Context, id, msg string) {
	msg = cleanText(msg, 2000)
	_, _ = s.Store.DB.Exec(ctx, `
		UPDATE ad_connectors SET last_error=$2 WHERE id=$1::uuid`, id, msg)
}

func ldapPasswordFromSecret(box *secretbox.Box, secretEnc []byte) (string, error) {
	if len(secretEnc) == 0 {
		return "", fmt.Errorf("brak hasła bind (secret) w konektorze")
	}
	plain, err := box.Open(secretEnc, nil)
	if err != nil {
		return "", fmt.Errorf("odszyfrowanie secret: %w", err)
	}
	return string(plain), nil
}