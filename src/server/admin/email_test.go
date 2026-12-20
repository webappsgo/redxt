package admin

import (
	"context"
	"testing"
)

func TestAdminAccountEmailChangeWaitsForMatchingVerification(t *testing.T) {
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(context.Background(), setupToken, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	account, err := svc.store.AdminByUsername(context.Background(), "site-manager")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetEmailVerificationPolicy(func() bool { return true }, func(context.Context) bool { return true })
	pending, err := svc.UpdateProfile(context.Background(), account.ID, account.Username, "new@example.test", nil,
		"correct horse battery staple", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Purpose != "account" || pending[0].Email != "new@example.test" {
		t.Fatalf("pending verifications = %#v", pending)
	}
	account, err = svc.store.AdminByID(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if account.Email != "root@example.test" || !account.EmailVerified {
		t.Fatalf("email changed before confirmation: %#v", account)
	}
	if err := svc.ValidateEmailVerification(context.Background(), pending[0].Token); err != nil {
		t.Fatalf("ValidateEmailVerification: %v", err)
	}
	if err := svc.CompleteEmailVerification(context.Background(), pending[0].Token); err != nil {
		t.Fatalf("CompleteEmailVerification: %v", err)
	}
	account, err = svc.store.AdminByID(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if account.Email != "new@example.test" || !account.EmailVerified {
		t.Fatalf("confirmed email = %#v", account)
	}
	if err := svc.CompleteEmailVerification(context.Background(), pending[0].Token); err == nil {
		t.Fatal("replayed verification token was accepted")
	}
}

func TestAdminNotificationEmailUsesAccountEmailWhenCleared(t *testing.T) {
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(context.Background(), setupToken, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	account, err := svc.store.AdminByUsername(context.Background(), "site-manager")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.db.ExecContext(context.Background(), `UPDATE admins SET notification_email = ?, notification_email_verified = 1 WHERE id = ?`, "alerts@example.test", account.ID); err != nil {
		t.Fatal(err)
	}
	svc.SetEmailVerificationPolicy(func() bool { return true }, func(context.Context) bool { return true })
	pending, err := svc.UpdateProfile(context.Background(), account.ID, account.Username, account.Email, nil,
		"correct horse battery staple", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("clearing optional email created verification: %#v", pending)
	}
	account, err = svc.store.AdminByID(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if account.NotificationEmail != "" || !account.NotificationEmailVerified {
		t.Fatalf("notification email was not cleared: %#v", account)
	}
}

func TestAdminEmailChangeAppliesImmediatelyWithoutWorkingSMTP(t *testing.T) {
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(context.Background(), setupToken, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	account, err := svc.store.AdminByUsername(context.Background(), "site-manager")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetEmailVerificationPolicy(func() bool { return true }, func(context.Context) bool { return false })
	pending, err := svc.UpdateProfile(context.Background(), account.ID, account.Username, "new@example.test", nil,
		"correct horse battery staple", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("SMTP-unavailable update created verification: %#v", pending)
	}
	account, err = svc.store.AdminByID(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if account.Email != "new@example.test" || !account.EmailVerified {
		t.Fatalf("email was not applied immediately: %#v", account)
	}
}
