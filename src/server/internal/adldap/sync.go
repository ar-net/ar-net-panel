// Package adldap performs Active Directory synchronization over LDAP/LDAPS.
package adldap

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

// Connector holds LDAP connection parameters for one AD connector row.
type Connector struct {
	Host     string
	Port     int
	UseTLS   bool
	BindDN   string
	Password string
	BaseDN   string
}

// SyncUser is one directory user extracted from LDAP.
type SyncUser struct {
	ObjectGUID  string
	SAM         string
	UPN         string
	DisplayName string
	DN          string
	Enabled     bool
	Raw         map[string]any
}

// SyncGroup is one directory group and optional member DNs.
type SyncGroup struct {
	ObjectGUID string
	Name       string
	DN         string
	MemberDNs  []string
}

// SyncResult counts objects seen during a sync run.
type SyncResult struct {
	Users      int
	Groups     int
	Membership int
}

const (
	ldapTimeout = 60 * time.Second
	pageSize    = 500
)

// Fetch queries users and groups under BaseDN via bind+search.
func Fetch(c Connector) (users []SyncUser, groups []SyncGroup, err error) {
	if strings.TrimSpace(c.Host) == "" {
		return nil, nil, fmt.Errorf("host jest pusty")
	}
	if strings.TrimSpace(c.BaseDN) == "" {
		return nil, nil, fmt.Errorf("base_dn jest pusty")
	}
	if strings.TrimSpace(c.BindDN) == "" {
		return nil, nil, fmt.Errorf("bind_dn jest pusty")
	}

	conn, err := dial(c)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	if err := conn.Bind(c.BindDN, c.Password); err != nil {
		return nil, nil, fmt.Errorf("bind LDAP nie powiódł się: %w", err)
	}

	userFilter := "(&(objectCategory=person)(objectClass=user))"
	userAttrs := []string{
		"objectGUID", "sAMAccountName", "userPrincipalName",
		"displayName", "distinguishedName", "userAccountControl",
	}
	entries, err := pagedSearch(conn, c.BaseDN, userFilter, userAttrs)
	if err != nil {
		return nil, nil, fmt.Errorf("wyszukiwanie użytkowników: %w", err)
	}
	for _, e := range entries {
		uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
		enabled := uac&2 == 0 // ACCOUNTDISABLE
		dn := firstNonEmpty(e.GetAttributeValue("distinguishedName"), e.DN)
		users = append(users, SyncUser{
			ObjectGUID:  objectGUIDString(e.GetRawAttributeValue("objectGUID")),
			SAM:         truncate(e.GetAttributeValue("sAMAccountName"), 256),
			UPN:         truncate(e.GetAttributeValue("userPrincipalName"), 320),
			DisplayName: truncate(firstNonEmpty(e.GetAttributeValue("displayName"), e.GetAttributeValue("sAMAccountName")), 300),
			DN:          truncate(dn, 2000),
			Enabled:     enabled,
			Raw:         entryRaw(e, userAttrs),
		})
	}

	groupFilter := "(objectClass=group)"
	groupAttrs := []string{
		"objectGUID", "sAMAccountName", "cn", "distinguishedName", "member",
	}
	gEntries, err := pagedSearch(conn, c.BaseDN, groupFilter, groupAttrs)
	if err != nil {
		return nil, nil, fmt.Errorf("wyszukiwanie grup: %w", err)
	}
	for _, e := range gEntries {
		name := firstNonEmpty(e.GetAttributeValue("sAMAccountName"), e.GetAttributeValue("cn"))
		dn := firstNonEmpty(e.GetAttributeValue("distinguishedName"), e.DN)
		groups = append(groups, SyncGroup{
			ObjectGUID: objectGUIDString(e.GetRawAttributeValue("objectGUID")),
			Name:       truncate(name, 300),
			DN:         truncate(dn, 2000),
			MemberDNs:  e.GetAttributeValues("member"),
		})
	}
	return users, groups, nil
}

func dial(c Connector) (*ldap.Conn, error) {
	host := strings.TrimSpace(c.Host)
	port := c.Port
	if port <= 0 {
		if c.UseTLS {
			port = 636
		} else {
			port = 389
		}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
	}

	var conn *ldap.Conn
	var err error
	if c.UseTLS && port == 636 {
		conn, err = ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(tlsCfg), ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}))
	} else {
		conn, err = ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}))
		if err == nil && c.UseTLS {
			err = conn.StartTLS(tlsCfg)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("połączenie LDAP: %w", err)
	}
	conn.SetTimeout(ldapTimeout)
	return conn, nil
}

func pagedSearch(conn *ldap.Conn, baseDN, filter string, attrs []string) ([]*ldap.Entry, error) {
	var all []*ldap.Entry
	paging := ldap.NewControlPaging(pageSize)
	for {
		req := ldap.NewSearchRequest(
			baseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0, 0, false,
			filter,
			attrs,
			nil,
		)
		req.Controls = []ldap.Control{paging}
		res, err := conn.Search(req)
		if err != nil {
			return nil, err
		}
		all = append(all, res.Entries...)

		updated, ok := findPagingControl(res.Controls)
		if !ok || len(updated) == 0 {
			break
		}
		paging = ldap.NewControlPaging(pageSize)
		paging.SetCookie(updated)
	}
	return all, nil
}

func findPagingControl(controls []ldap.Control) ([]byte, bool) {
	for _, ctrl := range controls {
		if pc, ok := ctrl.(*ldap.ControlPaging); ok {
			return pc.Cookie, true
		}
	}
	return nil, false
}

// objectGUIDString encodes AD objectGUID bytes as a stable uppercase UUID string.
func objectGUIDString(raw []byte) string {
	if len(raw) == 16 {
		return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X",
			binary.LittleEndian.Uint32(raw[0:4]),
			binary.LittleEndian.Uint16(raw[4:6]),
			binary.LittleEndian.Uint16(raw[6:8]),
			binary.BigEndian.Uint16(raw[8:10]),
			raw[10:16],
		)
	}
	if len(raw) > 0 {
		return hex.EncodeToString(raw)
	}
	return ""
}

func entryRaw(e *ldap.Entry, attrs []string) map[string]any {
	out := make(map[string]any, len(attrs))
	for _, a := range attrs {
		if a == "objectGUID" {
			out[a] = objectGUIDString(e.GetRawAttributeValue(a))
			continue
		}
		vals := e.GetAttributeValues(a)
		if len(vals) == 1 {
			out[a] = vals[0]
		} else if len(vals) > 1 {
			out[a] = vals
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}

// RawJSON marshals the per-object LDAP snapshot for storage.
func RawJSON(raw map[string]any) ([]byte, error) {
	if raw == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(raw)
}