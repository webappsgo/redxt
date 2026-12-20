package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestCurrentAdminReadOnlyDoesNotTouchSession(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	setupToken := seedSetupToken(t, serverDB)
	admin, err := svc.CompleteSetup(ctx, setupToken, "session-owner", "owner@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	token, _, err := svc.Login(ctx, admin.Username, "correct horse battery staple", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	hash := security.HashToken(token)
	oldActivity := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if _, err := database.ExecContext(ctx, svc.store.sessionDB, database.TimeoutWrite,
		`UPDATE admin_sessions SET last_active_at = ? WHERE session_hash = ?`, database.FormatTime(oldActivity), hash); err != nil {
		t.Fatalf("set old activity timestamp: %v", err)
	}
	if _, err := svc.CurrentAdminReadOnly(ctx, token); err != nil {
		t.Fatalf("CurrentAdminReadOnly: %v", err)
	}
	unchanged, err := svc.store.SessionByHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByHash after read-only resolve: %v", err)
	}
	if !unchanged.LastActive.Equal(oldActivity) {
		t.Fatalf("read-only resolve changed last_active_at from %s to %s", oldActivity, unchanged.LastActive)
	}
	if _, err := svc.CurrentAdmin(ctx, token); err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	updated, err := svc.store.SessionByHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByHash after ordinary resolve: %v", err)
	}
	if !updated.LastActive.After(unchanged.LastActive) {
		t.Fatalf("ordinary resolve did not touch activity: before=%s after=%s", unchanged.LastActive, updated.LastActive)
	}
}

func TestAdminCurrentAdminDoesNotExtendActivityOnHEAD(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	h.config.Server.Session.ExtendOnActivity = true
	hash := security.HashToken(sessionToken)
	oldActivity := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if _, err := database.ExecContext(context.Background(), svc.store.sessionDB, database.TimeoutWrite,
		`UPDATE admin_sessions SET last_active_at = ? WHERE session_hash = ?`, database.FormatTime(oldActivity), hash); err != nil {
		t.Fatalf("set old activity timestamp: %v", err)
	}
	request := func(method string) *http.Request {
		req := httptest.NewRequest(method, h.config.AdminBasePath()+"/", nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
		return req
	}
	if _, ok := h.currentAdmin(request(http.MethodHead)); !ok {
		t.Fatal("HEAD did not resolve the valid admin session")
	}
	unchanged, err := svc.store.SessionByHash(context.Background(), hash)
	if err != nil {
		t.Fatalf("SessionByHash after HEAD: %v", err)
	}
	if !unchanged.LastActive.Equal(oldActivity) {
		t.Fatalf("HEAD changed last_active_at from %s to %s", oldActivity, unchanged.LastActive)
	}
	if _, ok := h.currentAdmin(request(http.MethodGet)); !ok {
		t.Fatal("GET did not resolve the valid admin session")
	}
	updated, err := svc.store.SessionByHash(context.Background(), hash)
	if err != nil {
		t.Fatalf("SessionByHash after GET: %v", err)
	}
	if !updated.LastActive.After(unchanged.LastActive) {
		t.Fatalf("GET did not extend enabled activity: before=%s after=%s", unchanged.LastActive, updated.LastActive)
	}
}
