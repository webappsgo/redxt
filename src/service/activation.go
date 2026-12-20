package service

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// AdminActivation is the one-time activation credential returned to the
// trusted admin API layer for immediate email delivery or one-time disclosure.
type AdminActivation struct {
	User  model.User
	Token string
}

// CreateUserForAdminActivation creates a passwordless user and personal org,
// storing only the SHA-256 digest of a 24-hour activation credential.
func (s *Service) CreateUserForAdminActivation(ctx context.Context, username, email, role string) (AdminActivation, error) {
	if !s.users().Enabled || !s.RegistrationMode().AdminCreateAllowed() {
		return AdminActivation{}, ErrDisabled
	}
	username, err := user.ValidateUsernameWithExtra(username, s.users().UsernameBlocklistExtra)
	if err != nil {
		if errors.Is(err, user.ErrNameReserved) {
			return AdminActivation{}, ErrConflict
		}
		return AdminActivation{}, validationError(err.Error())
	}
	email, err = user.ValidateEmail(email)
	if err != nil {
		return AdminActivation{}, validationError(err.Error())
	}
	if role == "" {
		role = "user"
	}
	switch role {
	case "admin", "moderator", "user":
	default:
		return AdminActivation{}, validationError("role must be admin, moderator, or user")
	}
	token, err := security.GenerateOneShotToken()
	if err != nil {
		return AdminActivation{}, err
	}
	created := s.now()
	account, err := s.store.CreatePendingUserActivation(ctx, model.User{
		Username: username,
		Email:    email,
		Role:     role,
	}, security.HashToken(token), created, created.Add(24*time.Hour))
	if err != nil {
		return AdminActivation{}, mapStoreErr(err)
	}
	return AdminActivation{User: account, Token: token}, nil
}

// CompleteUserActivation validates the password before consuming the token.
func (s *Service) CompleteUserActivation(ctx context.Context, token, password string) error {
	if token == "" {
		return ErrNotFound
	}
	if err := s.passwordPolicy().ValidatePassword(password); err != nil {
		return validationError(err.Error())
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		return err
	}
	err = s.store.ActivateUser(ctx, security.HashToken(token), hash, s.now())
	if errors.Is(err, store.ErrProofRequired) {
		return ErrNotFound
	}
	return mapStoreErr(err)
}

// ValidateUserActivation checks a token without consuming it.
func (s *Service) ValidateUserActivation(ctx context.Context, token string) error {
	if token == "" {
		return ErrNotFound
	}
	valid, err := s.store.UserActivationValid(ctx, security.HashToken(token), s.now())
	if err != nil {
		return err
	}
	if !valid {
		return ErrNotFound
	}
	return nil
}
