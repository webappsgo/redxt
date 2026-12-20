package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestUserTokensPageLocalizesTimesAndKeepsJSONUTC(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "tokenlocale")
	var userID int64
	if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "tokenlocale").Scan(&userID); err != nil {
		t.Fatalf("load user ID: %v", err)
	}
	if _, err := ts.db.Exec(`UPDATE users SET timezone = ? WHERE id = ?`, "America/Los_Angeles", userID); err != nil {
		t.Fatalf("set timezone preference: %v", err)
	}
	prefs, err := ts.svc.Preferences(context.Background(), userID)
	if err != nil {
		t.Fatalf("load preferences: %v", err)
	}
	prefs.DateFormat, prefs.TimeFormat = "auto", "auto"
	if err := ts.svc.SavePreferences(context.Background(), prefs); err != nil {
		t.Fatalf("save preferences: %v", err)
	}
	secret, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.New(ts.db).CreateToken(context.Background(), model.Token{
		OwnerType: string(security.OwnerUser), OwnerID: userID, Name: "locale-test",
		Hash: security.HashToken(secret), Prefix: security.TokenPrefixDisplay(secret), Last4: security.TokenLast4(secret),
		Scope: string(security.ScopeRead), OrgID: 1,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	createdAt, lastUsedAt, expiresAt := "2026-01-05T19:04:07Z", "2026-01-05T20:04:07Z", "2026-01-12T19:04:07Z"
	if _, err := ts.db.Exec(`UPDATE tokens SET created_at = ?, last_used_at = ?, expires_at = ? WHERE id = ?`, createdAt, lastUsedAt, expiresAt, token.ID); err != nil {
		t.Fatalf("set token timestamps: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Accept-Language", "de")
	request.AddCookie(session)
	page := httptest.NewRecorder()
	ts.mux.ServeHTTP(page, request)
	for _, want := range []string{
		`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 11:04:07 PST",
		`datetime="2026-01-05T20:04:07Z"`, "05.01.2026 12:04:07 PST",
		`datetime="2026-01-12T19:04:07Z"`, "12.01.2026 11:04:07 PST",
	} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Fatalf("localized token page missing %q: status=%d body=%s", want, page.Code, page.Body.String())
		}
	}
	api := ts.do(t, http.MethodGet, ts.base+"/users/tokens", nil, session)
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), createdAt) || !strings.Contains(api.Body.String(), lastUsedAt) || !strings.Contains(api.Body.String(), expiresAt) {
		t.Fatalf("token API did not preserve UTC timestamps: status=%d body=%s", api.Code, api.Body.String())
	}
}

func TestValidDateTimePreferences(t *testing.T) {
	tests := []struct {
		dateFormat string
		timeFormat string
		want       bool
	}{
		{dateFormat: "auto", timeFormat: "auto", want: true},
		{dateFormat: "YYYY-MM-DD", timeFormat: "12h", want: true},
		{dateFormat: "MM/DD/YYYY", timeFormat: "24h", want: true},
		{dateFormat: "DD/MM/YYYY", timeFormat: "auto", want: true},
		{dateFormat: "iso", timeFormat: "auto", want: true},
		{dateFormat: "invalid", timeFormat: "auto"},
		{dateFormat: "auto", timeFormat: "invalid"},
	}
	for _, test := range tests {
		if got := validDateTimePreferences(test.dateFormat, test.timeFormat); got != test.want {
			t.Errorf("validDateTimePreferences(%q, %q) = %v, want %v", test.dateFormat, test.timeFormat, got, test.want)
		}
	}
}
