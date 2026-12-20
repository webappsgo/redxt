package service

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestResolveSessionReadOnlyDoesNotExtendActivity(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "readonly-session-user")
	now := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	svc.config.Server.Session.ExtendOnActivity = true
	login, err := svc.Login(ctx, LoginInput{Identifier: account.Username, Password: testPassword})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	hash := security.HashToken(login.SessionToken)
	before, err := svc.store.SessionByHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByHash before: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := svc.ResolveSessionReadOnly(ctx, login.SessionToken); err != nil {
		t.Fatalf("ResolveSessionReadOnly: %v", err)
	}
	unchanged, err := svc.store.SessionByHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByHash after read-only resolve: %v", err)
	}
	if !unchanged.LastActive.Equal(before.LastActive) {
		t.Fatalf("read-only resolve changed last_active_at from %s to %s", before.LastActive, unchanged.LastActive)
	}
	if _, _, err := svc.ResolveSession(ctx, login.SessionToken); err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	updated, err := svc.store.SessionByHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByHash after ordinary resolve: %v", err)
	}
	if !updated.LastActive.After(unchanged.LastActive) {
		t.Fatalf("ordinary resolve did not extend activity: before=%s after=%s", unchanged.LastActive, updated.LastActive)
	}
	now = updated.ExpiresAt
	if _, _, err := svc.ResolveSessionReadOnly(ctx, login.SessionToken); err == nil {
		t.Fatal("read-only resolve accepted an expired session")
	}
	if _, err := svc.store.SessionByHash(ctx, hash); err != nil {
		t.Fatalf("read-only resolve deleted an expired session: %v", err)
	}
}

func TestResolveSessionEnforcesConfiguredIdleTimeout(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "idle-timeout-user")
	now := time.Now().UTC().Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	svc.config.Server.Session.User.IdleTimeout = config.Duration(time.Second)
	svc.config.Server.Session.User.MaxAge = config.Duration(2 * 24 * time.Hour)
	login, err := svc.Login(ctx, LoginInput{Identifier: account.Username, Password: testPassword})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !login.Session.ExpiresAt.Equal(now.Add(2 * 24 * time.Hour)) {
		t.Fatalf("user session expiry = %s, want two days after creation", login.Session.ExpiresAt)
	}
	now = now.Add(2 * time.Second)
	if _, _, err := svc.ResolveSessionReadOnly(ctx, login.SessionToken); err == nil {
		t.Fatal("ResolveSessionReadOnly accepted a session past its idle timeout")
	}
}
