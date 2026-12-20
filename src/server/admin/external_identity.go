package admin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// ExternalAdminInput is the already-validated identity and first-login data
// supplied by an external authentication flow.
type ExternalAdminInput struct {
	Source       string
	ExternalID   string
	Username     string
	Email        string
	PasswordHash string
	Groups       []string
	AdminMatch   bool
}

// CreateExternalAdmin validates the local fallback credential required for a
// first external-admin login, then stores its Argon2id hash.
func (s *Service) CreateExternalAdmin(ctx context.Context, in ExternalAdminInput, username, password, confirmation string) (Admin, error) {
	name, err := user.ValidateAdminName(username)
	if err != nil {
		return Admin{}, ErrInvalidCredentials
	}
	if err := s.ValidateExternalAdminPassword(password, confirmation); err != nil {
		return Admin{}, err
	}
	if _, err := s.store.AdminByUsername(ctx, name); err == nil {
		return Admin{}, ErrConflict
	} else if !errors.Is(err, ErrNotFound) {
		return Admin{}, err
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		return Admin{}, err
	}
	in.Username, in.PasswordHash, in.AdminMatch = name, hash, true
	account, _, err := s.SyncExternalAdmin(ctx, in)
	return account, err
}

// ValidateExternalAdminPassword applies the same password policy as local admin creation.
func (s *Service) ValidateExternalAdminPassword(password, confirmation string) error {
	if password == "" || password != confirmation || password != strings.TrimSpace(password) {
		return ErrInvalidCredentials
	}
	return (user.PasswordPolicy{
		MinLength: s.password.MinLength, RequireUppercase: s.password.RequireUppercase,
		RequireLowercase: s.password.RequireLowercase, RequireNumber: s.password.RequireNumber,
		RequireSpecial: s.password.RequireSpecial,
	}).ValidatePassword(password)
}

// ExternalAdminUsernameAvailable checks an admin name without exposing the account record.
func (s *Service) ExternalAdminUsernameAvailable(ctx context.Context, username string) (bool, error) {
	if _, err := user.ValidateAdminName(username); err != nil {
		return false, nil
	}
	_, err := s.store.AdminByUsername(ctx, username)
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

// ExternalAdminByIdentity returns an existing provider-linked admin only.
func (s *Service) ExternalAdminByIdentity(ctx context.Context, source, externalID string) (Admin, error) {
	if s == nil || s.store == nil || !validExternalIdentity(source, externalID) {
		return Admin{}, ErrNotFound
	}
	return s.store.AdminByExternalIdentity(ctx, source, externalID)
}

// SyncExternalAdmin creates or refreshes a mapped Server Admin. A new admin
// requires a caller-validated local fallback password hash; provider passwords
// are never accepted here.
func (s *Service) SyncExternalAdmin(ctx context.Context, in ExternalAdminInput) (Admin, bool, error) {
	if s == nil || s.store == nil || !validExternalIdentity(in.Source, in.ExternalID) {
		return Admin{}, false, ErrInvalidCredentials
	}
	groups, err := externalGroupsJSON(in.Groups)
	if err != nil {
		return Admin{}, false, err
	}
	account, lookupErr := s.store.AdminByExternalIdentity(ctx, in.Source, in.ExternalID)
	if errors.Is(lookupErr, ErrNotFound) {
		if !in.AdminMatch {
			return Admin{}, false, ErrNotFound
		}
		if strings.TrimSpace(in.Username) == "" || in.PasswordHash == "" {
			return Admin{}, true, ErrInvalidCredentials
		}
		created, createErr := s.store.CreateAdmin(ctx, Admin{
			Username: in.Username, Email: in.Email, PasswordHash: in.PasswordHash,
			Source: in.Source, ExternalID: in.ExternalID, Groups: groups, LastSyncAt: time.Now().UTC(),
		})
		if createErr != nil {
			return Admin{}, false, createErr
		}
		return created, true, nil
	}
	if lookupErr != nil {
		return Admin{}, false, lookupErr
	}
	if !in.AdminMatch {
		if err := s.store.DeleteAdminSessions(ctx, account.ID); err != nil {
			return Admin{}, false, err
		}
		if _, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
			`UPDATE admins SET disabled = 1, groups = ?, last_sync = ?, updated_at = ? WHERE id = ? AND source = ? AND external_id = ?`,
			groups, database.FormatTime(time.Now().UTC()), database.FormatTime(time.Now().UTC()), account.ID, in.Source, in.ExternalID); err != nil {
			return Admin{}, false, err
		}
		return Admin{}, false, ErrInvalidCredentials
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE admins SET email = ?, groups = ?, last_sync = ?, disabled = 0, updated_at = ? WHERE id = ? AND source = ? AND external_id = ?`,
		in.Email, groups, database.FormatTime(time.Now().UTC()), database.FormatTime(time.Now().UTC()), account.ID, in.Source, in.ExternalID)
	if err != nil {
		return Admin{}, false, err
	}
	account.Email, account.Groups, account.LastSyncAt, account.Disabled = in.Email, groups, time.Now().UTC(), false
	return account, false, nil
}

// CompleteExternalLogin applies the shared admin MFA policy and returns either
// a partial challenge or a fully attributed browser-session credential.
func (s *Service) CompleteExternalLogin(ctx context.Context, adminID int64, ip, agent, source, idpSID, idpSub string) (string, Admin, bool, error) {
	if s == nil || s.store == nil || adminID < 1 || !validExternalIdentity(source, idpSub) {
		return "", Admin{}, false, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Disabled {
		return "", Admin{}, false, ErrInvalidCredentials
	}
	linked, err := s.store.AdminByExternalIdentity(ctx, source, idpSub)
	if err != nil || linked.ID != adminID {
		return "", Admin{}, false, ErrInvalidCredentials
	}
	if err := s.store.RecordLoginSuccess(ctx, adminID); err != nil {
		return "", Admin{}, false, err
	}
	enabled, err := s.TwoFactorEnabled(ctx, adminID)
	if err != nil {
		return "", Admin{}, false, err
	}
	if enabled {
		partial, err := serverstore.New(s.store.db).CreateExternalPartialSession(ctx, "admin", adminID, ip, agent,
			s.partialSessionTTL, source, idpSID, idpSub)
		return partial, account, true, err
	}
	token, err := s.OpenExternalSession(ctx, adminID, ip, agent, source, idpSID, idpSub, false)
	return token, account, false, err
}

// CompleteExternalAPILogin returns the same MFA challenge or session credential
// as browser login for a native client to retain and send as its admin cookie.
func (s *Service) CompleteExternalAPILogin(ctx context.Context, adminID int64, ip, agent, source, idpSID, idpSub string) (string, Admin, bool, error) {
	return s.CompleteExternalLogin(ctx, adminID, ip, agent, source, idpSID, idpSub)
}

// RevokeExternalAdminAccess disables a provider-linked admin and ends every
// admin session when its current group mapping no longer grants access.
func (s *Service) RevokeExternalAdminAccess(ctx context.Context, source, externalID string) (bool, error) {
	if s == nil || s.store == nil || !validExternalIdentity(source, externalID) {
		return false, ErrInvalidCredentials
	}
	account, err := s.store.AdminByExternalIdentity(ctx, source, externalID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE admins SET disabled = 1, updated_at = ? WHERE id = ? AND source = ? AND external_id = ?`,
		database.FormatTime(time.Now().UTC()), account.ID, source, externalID); err != nil {
		return false, err
	}
	if _, err = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite, `DELETE FROM admin_sessions WHERE admin_id = ?`, account.ID); err != nil {
		return false, err
	}
	return true, nil
}

// RevokeExternalProviderSessions ends admin and user sessions and pending
// browser transactions created by a deleted external provider.
func (s *Service) RevokeExternalProviderSessions(ctx context.Context, source string) (int64, int64, error) {
	if s == nil || s.store == nil || !validProviderSource(source) {
		return 0, 0, ErrInvalidCredentials
	}
	admins, err := s.store.RevokeExternalSessions(ctx, source)
	if err != nil {
		return 0, 0, err
	}
	users, err := serverstore.New(s.store.db).RevokeExternalSessions(ctx, source)
	if err != nil {
		return admins, 0, err
	}
	kind, provider, _ := strings.Cut(source, ":")
	if err := externalauth.RemoveProviderTransactions(ctx, s.serverDB, kind, provider); err != nil {
		return admins, users, err
	}
	return admins, users, nil
}

func validExternalIdentity(source, externalID string) bool {
	if len(externalID) == 0 || len(externalID) > 255 || !validProviderSource(source) {
		return false
	}
	return true
}

func validProviderSource(source string) bool {
	for _, prefix := range []string{"oidc:", "ldap:", "saml:"} {
		if strings.HasPrefix(source, prefix) && len(source) > len(prefix) {
			return !strings.ContainsAny(strings.TrimPrefix(source, prefix), "/\\")
		}
	}
	return false
}

func externalGroupsJSON(groups []string) (string, error) {
	clean := make([]string, 0, len(groups))
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		if strings.TrimSpace(group) == "" || len(group) > 1024 {
			return "", ErrInvalidCredentials
		}
		if _, ok := seen[group]; ok {
			continue
		}
		seen[group] = struct{}{}
		clean = append(clean, group)
	}
	encoded, err := json.Marshal(clean)
	return string(encoded), err
}
