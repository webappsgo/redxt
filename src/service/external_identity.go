package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

// ExternalUserInput contains provider-validated values for first-login sync.
type ExternalUserInput struct {
	Source       string
	ExternalID   string
	Username     string
	Email        string
	DisplayName  string
	Groups       []string
	Role         string
	AutoRegister bool
}

// SyncExternalUser creates a newly approved external account or refreshes a
// previously linked account using its immutable provider identity.
func (s *Service) SyncExternalUser(ctx context.Context, in ExternalUserInput) (model.User, bool, error) {
	if s == nil || !validExternalSource(in.Source) || in.ExternalID == "" || len(in.ExternalID) > 255 {
		return model.User{}, false, ErrInvalidCredentials
	}
	if in.Role != "admin" && in.Role != "moderator" && in.Role != "user" {
		return model.User{}, false, ErrInvalidCredentials
	}
	account, err := s.store.UserByExternalIdentity(ctx, in.Source, in.ExternalID)
	if err == nil {
		if !account.Active() {
			return model.User{}, false, ErrInvalidCredentials
		}
		groups, marshalErr := marshalExternalGroups(in.Groups)
		if marshalErr != nil {
			return model.User{}, false, marshalErr
		}
		account.Email, account.DisplayName, account.Role = in.Email, in.DisplayName, in.Role
		account.Groups, account.LastSyncAt = groups, time.Now().UTC()
		if err := s.store.UpdateExternalUser(ctx, account); err != nil {
			return model.User{}, false, err
		}
		return account, false, nil
	}
	if !errors.Is(err, store.ErrNotFound) || !in.AutoRegister {
		return model.User{}, false, ErrInvalidCredentials
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return model.User{}, true, ErrInvalidCredentials
	}
	secret, err := security.RandomString(security.RandomLength)
	if err != nil {
		return model.User{}, true, err
	}
	passwordHash, err := security.HashPassword(secret)
	if err != nil {
		return model.User{}, true, err
	}
	groups, err := marshalExternalGroups(in.Groups)
	if err != nil {
		return model.User{}, true, err
	}
	created, err := s.store.CreateUser(ctx, model.User{
		Username: username, Email: in.Email, PasswordHash: passwordHash,
		Source: in.Source, ExternalID: in.ExternalID, Groups: groups, LastSyncAt: time.Now().UTC(),
		DisplayName: in.DisplayName, Role: in.Role, Visibility: model.VisibilityPrivate,
		AvatarType: "gravatar", Status: model.StatusActive, AccountStatus: model.StatusActive,
	})
	if err != nil {
		return model.User{}, true, err
	}
	return created, true, nil
}

// CompleteExternalLogin creates a regular session or the common MFA challenge.
func (s *Service) CompleteExternalLogin(ctx context.Context, userID int64, ip, agent, source, idpSID, idpSub string) (LoginResult, error) {
	if s == nil || userID < 1 || !validExternalSource(source) || idpSub == "" || len(idpSub) > 255 {
		return LoginResult{}, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil || !account.Active() || account.Source != source || account.ExternalID != idpSub {
		return LoginResult{}, ErrInvalidCredentials
	}
	if err := s.store.RecordLoginSuccess(ctx, userID); err != nil {
		return LoginResult{}, err
	}
	twoFactor, err := s.twoFactorEnabled(ctx, userID)
	if err != nil {
		return LoginResult{}, err
	}
	if twoFactor {
		partial, err := s.store.CreateExternalPartialSession(ctx, "user", userID, ip, agent,
			s.config.Server.Auth.PartialSessionTTL.Duration(), source, idpSID, idpSub)
		return LoginResult{User: account, PartialToken: partial, TwoFactorPending: true}, err
	}
	token, session, err := s.openSessionWithIdentity(ctx, userID, ip, agent, true, source, idpSID, idpSub)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{User: account, SessionToken: token, Session: session}, nil
}

func validExternalSource(source string) bool {
	return strings.HasPrefix(source, "oidc:") && len(source) > 5 ||
		strings.HasPrefix(source, "ldap:") && len(source) > 5 ||
		strings.HasPrefix(source, "saml:") && len(source) > 5
}

func marshalExternalGroups(groups []string) (string, error) {
	clean := make([]string, 0, len(groups))
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		if strings.TrimSpace(group) == "" || len(group) > 1024 {
			return "", ErrInvalidCredentials
		}
		if _, exists := seen[group]; exists {
			continue
		}
		seen[group] = struct{}{}
		clean = append(clean, group)
	}
	encoded, err := json.Marshal(clean)
	return string(encoded), err
}
