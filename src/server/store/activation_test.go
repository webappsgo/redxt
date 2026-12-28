package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestUserActivationConsumesTokenAndSetsPasswordAtomically(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, model.User{
		Username: "activate-me", Email: "activate@example.test", PasswordHash: "",
		DisplayName: "activate-me", Role: "user", Visibility: model.VisibilityPrivate,
		Status: model.StatusActive, AccountStatus: model.StatusPendingActivation,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateUserActivation(ctx, u.ID, "sha256-digest", now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateUser(ctx, "sha256-digest", "argon2id-hash", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err := s.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccountStatus != model.StatusActive || !got.EmailVerified || got.PasswordHash != "argon2id-hash" || !got.PasswordChangedAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("activated user = %+v", got)
	}
	if err := s.ActivateUser(ctx, "sha256-digest", "other-hash", now.Add(2*time.Minute)); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("replay error = %v, want ErrProofRequired", err)
	}
}

func TestExpiredUserActivationDoesNotChangeAccount(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, model.User{
		Username: "expired-user", Email: "expired@example.test", DisplayName: "expired-user",
		Role: "user", Visibility: model.VisibilityPrivate, Status: model.StatusActive,
		AccountStatus: model.StatusPendingActivation,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateUserActivation(ctx, u.ID, "expired-digest", now.Add(-25*time.Hour), now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateUser(ctx, "expired-digest", "argon2id-hash", now); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("expired activation error = %v, want ErrProofRequired", err)
	}
	got, err := s.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccountStatus != model.StatusPendingActivation || got.PasswordHash != "" {
		t.Fatalf("expired activation changed account: %+v", got)
	}
}
