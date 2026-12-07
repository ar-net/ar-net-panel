package store

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrInvalid is returned for malformed input.
var ErrInvalid = errors.New("invalid")

// User is a panel operator or client-portal account.
type User struct {
	ID                 string     `json:"id"`
	Email              string     `json:"email"`
	DisplayName        string     `json:"display_name"`
	PasswordHash       string     `json:"-"`
	Role               string     `json:"role"`
	TenantID           string     `json:"tenant_id,omitempty"`
	BranchID           string     `json:"branch_id,omitempty"`
	TenantName         string     `json:"tenant_name,omitempty"`
	BranchName         string     `json:"branch_name,omitempty"`
	TOTPSecretEnc      []byte     `json:"-"`
	TOTPEnabled        bool       `json:"totp_enabled"`
	TOTPLastStep       int64      `json:"-"`
	MustChangePassword bool       `json:"must_change_password"`
	FailedAttempts     int        `json:"-"`
	LockedUntil        *time.Time `json:"locked_until,omitempty"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	Disabled           bool       `json:"disabled"`
	WindowsAccounts    []string   `json:"windows_accounts,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

const userCols = `u.id::text, u.email, u.display_name, u.password_hash, u.role::text,
	COALESCE(u.tenant_id::text,''), COALESCE(u.branch_id::text,''),
	COALESCE(t.name,''), COALESCE(b.name,''),
	u.totp_secret_enc, u.totp_enabled, u.totp_last_step,
	u.must_change_password, u.failed_attempts, u.locked_until, u.last_login_at, u.disabled,
	COALESCE(u.windows_accounts, '{}'), u.created_at`

const userFrom = `users u LEFT JOIN tenants t ON t.id=u.tenant_id LEFT JOIN branches b ON b.id=u.branch_id`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &u.Role,
		&u.TenantID, &u.BranchID, &u.TenantName, &u.BranchName,
		&u.TOTPSecretEnc, &u.TOTPEnabled, &u.TOTPLastStep,
		&u.MustChangePassword, &u.FailedAttempts, &u.LockedUntil, &u.LastLoginAt, &u.Disabled, &u.WindowsAccounts, &u.CreatedAt)
	if u.WindowsAccounts == nil {
		u.WindowsAccounts = []string{}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// UserByEmail looks up a user.
func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.DB.QueryRow(ctx, `SELECT `+userCols+` FROM `+userFrom+` WHERE u.email=$1`, email))
}

// UserByID looks up a user.
func (s *Store) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.DB.QueryRow(ctx, `SELECT `+userCols+` FROM `+userFrom+` WHERE u.id=$1`, id))
}

// ListUsers returns all users.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+userCols+` FROM `+userFrom+` ORDER BY u.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// CountUsers returns number of users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// CreateUserTx inserts a user (must_change_password=true, TOTP not enrolled).
// tenantID/branchID may be empty for MSP staff; client users require tenantID.
func CreateUserTx(ctx context.Context, tx pgx.Tx, email, name, role, hash, tenantID, branchID string) (string, error) {
	var id string
	var tid, bid any
	if tenantID != "" {
		tid = tenantID
	}
	if branchID != "" {
		bid = branchID
	}
	err := tx.QueryRow(ctx, `INSERT INTO users (email, display_name, role, password_hash, must_change_password, tenant_id, branch_id)
		VALUES ($1,$2,$3::user_role,$4,true,$5::uuid,$6::uuid) RETURNING id::text`, email, name, role, hash, tid, bid).Scan(&id)
	return id, err
}

// RegisterFailure increments failed attempts and locks after `max` failures.
func (s *Store) RegisterFailure(ctx context.Context, id string, max int, lockFor time.Duration) (locked bool, err error) {
	err = s.DB.QueryRow(ctx, `UPDATE users SET failed_attempts = failed_attempts + 1,
		locked_until = CASE WHEN failed_attempts + 1 >= $2 THEN now() + make_interval(secs => $3::float8) ELSE locked_until END
		WHERE id=$1 RETURNING failed_attempts >= $2`, id, max, lockFor.Seconds()).Scan(&locked)
	if locked {
		_, err = s.DB.Exec(ctx, `UPDATE users SET failed_attempts=0 WHERE id=$1`, id)
	}
	return locked, err
}

// ResetFailures clears the failure counter.
func (s *Store) ResetFailures(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx, `UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=$1`, id)
	return err
}

// SetPendingTOTP stores an encrypted secret not yet confirmed.
func (s *Store) SetPendingTOTP(ctx context.Context, id string, enc []byte) error {
	_, err := s.DB.Exec(ctx, `UPDATE users SET totp_secret_enc=$2 WHERE id=$1 AND NOT totp_enabled`, id, enc)
	return err
}

// MarkTOTPStep stores the last accepted TOTP step (replay protection); optionally enables TOTP.
// Returns false if another request already used this step.
func (s *Store) MarkTOTPStep(ctx context.Context, id string, step int64, enable bool) (bool, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE users SET totp_last_step=$2, totp_enabled = totp_enabled OR $3,
		failed_attempts=0, locked_until=NULL, last_login_at=now() WHERE id=$1 AND totp_last_step < $2`, id, step, enable)
	return tag.RowsAffected() == 1, err
}

// ReplaceRecoveryCodesTx sets new recovery code hashes.
func ReplaceRecoveryCodesTx(ctx context.Context, tx pgx.Tx, userID string, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1,$2)`, userID, h); err != nil {
			return err
		}
	}
	return nil
}

// UseRecoveryCode marks a code used; returns false if not found/used.
func (s *Store) UseRecoveryCode(ctx context.Context, userID string, hash []byte) (bool, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE user_recovery_codes SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, userID, hash)
	return tag.RowsAffected() == 1, err
}

// RemainingRecoveryCodes counts unused codes.
func (s *Store) RemainingRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM user_recovery_codes WHERE user_id=$1 AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// SetPasswordTx updates password and clears must_change flag (or sets it for resets).
// Requires migration 00090: enables LOCAL arnet.allow_password_change so the DB guard allows the UPDATE.
func SetPasswordTx(ctx context.Context, tx pgx.Tx, id, hash string, mustChange bool) error {
	if _, err := tx.Exec(ctx, `SELECT set_config('arnet.allow_password_change', 'on', true)`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2, must_change_password=$3, failed_attempts=0, locked_until=NULL WHERE id=$1`, id, hash, mustChange)
	return err
}

// ResetMFATx disables TOTP so it must be re-enrolled on next login.
func ResetMFATx(ctx context.Context, tx pgx.Tx, id string) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET totp_enabled=false, totp_secret_enc=NULL, totp_last_step=0 WHERE id=$1`, id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id)
	return err
}

// SetDisabledTx enables/disables a user and kills sessions.
func SetDisabledTx(ctx context.Context, tx pgx.Tx, id string, disabled bool) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET disabled=$2 WHERE id=$1`, id, disabled); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id)
	return err
}

// SetWindowsAccountsTx stores SAM accounts used to filter Activity for client portal users.
func SetWindowsAccountsTx(ctx context.Context, tx pgx.Tx, id string, accounts []string) error {
	if accounts == nil {
		accounts = []string{}
	}
	_, err := tx.Exec(ctx, `UPDATE users SET windows_accounts=$2 WHERE id=$1`, id, accounts)
	return err
}

// Session is a browser session.
type Session struct {
	ID          string
	UserID      string
	CSRFToken   string
	ExpiresAt   time.Time
	LastSeenAt  time.Time
	CreatedAt   time.Time
	MFAVerified bool
}

// CreateSession stores a session (only the token hash).
func (s *Store) CreateSession(ctx context.Context, userID string, tokenHash []byte, csrf string, ip netip.Addr, ua string, expires time.Time, mfa bool) error {
	var ipv any
	if ip.IsValid() {
		ipv = ip.String()
	}
	if len(ua) > 300 {
		ua = ua[:300]
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO sessions (user_id, token_hash, csrf_token, ip, user_agent, expires_at, mfa_verified)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, userID, tokenHash, csrf, ipv, ua, expires, mfa)
	return err
}

// SessionByToken returns a non-expired session.
func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte) (*Session, error) {
	var se Session
	err := s.DB.QueryRow(ctx, `SELECT id::text, user_id::text, csrf_token, expires_at, last_seen_at, created_at, mfa_verified
		FROM sessions WHERE token_hash=$1 AND expires_at > now()`, tokenHash).
		Scan(&se.ID, &se.UserID, &se.CSRFToken, &se.ExpiresAt, &se.LastSeenAt, &se.CreatedAt, &se.MFAVerified)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &se, err
}

// TouchSession updates last_seen_at.
func (s *Store) TouchSession(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx, `UPDATE sessions SET last_seen_at=now() WHERE id=$1`, id)
	return err
}

// DeleteSession removes a session.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM sessions WHERE id=$1`, id)
	return err
}

// PurgeExpiredSessions deletes old sessions.
func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
	return err
}
