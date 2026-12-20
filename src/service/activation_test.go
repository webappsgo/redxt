package service

import (
	"context"
	"errors"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestAdminActivationCreatesPasswordlessUserAndCompletesOnce(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	issued, err := svc.CreateUserForAdminActivation(ctx, "activation-user", "Activation@Example.test", "moderator")
	if err != nil {
		t.Fatal(err)
	}
	if issued.User.AccountStatus != model.StatusPendingActivation || issued.User.PasswordHash != "" || issued.User.Role != "moderator" {
		t.Fatalf("pending account = %+v", issued.User)
	}
	var storedHash string
	if err := svc.Store().DB().QueryRowContext(ctx, `SELECT token_hash FROM user_activations WHERE user_id = ?`, issued.User.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != security.HashToken(issued.Token) || storedHash == issued.Token {
		t.Fatal("activation credential was not stored only as a SHA-256 digest")
	}
	if err := svc.CompleteUserActivation(ctx, issued.Token, testPassword); err != nil {
		t.Fatal(err)
	}
	account, err := svc.Store().UserByID(ctx, issued.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !account.Active() || account.AccountStatus != model.StatusActive || account.PasswordHash == "" || account.PasswordChangedAt.IsZero() {
		t.Fatalf("activated account = %+v", account)
	}
	if err := svc.CompleteUserActivation(ctx, issued.Token, testPassword); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed activation error = %v, want ErrNotFound", err)
	}
}

func TestAdminActivationHonorsRegistrationModeAndRoleContract(t *testing.T) {
	svc := newTestService(t)
	svc.config.Server.Users.Registration.Mode = "disabled"
	if _, err := svc.CreateUserForAdminActivation(context.Background(), "blocked-user", "blocked@example.test", "user"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled mode error = %v, want ErrDisabled", err)
	}
	svc.config.Server.Users.Registration.Mode = "open"
	if _, err := svc.CreateUserForAdminActivation(context.Background(), "bad-role", "bad-role@example.test", "owner"); !errors.Is(err, ErrValidation) {
		t.Fatalf("unsupported role error = %v, want ErrValidation", err)
	}
}
