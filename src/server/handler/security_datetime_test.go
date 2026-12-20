package handler

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

func TestUserSecurityPageLocalizesSessionActivityTime(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "securitylocale")
	var userID int64
	if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "securitylocale").Scan(&userID); err != nil {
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
	language := &http.Cookie{Name: ts.handler.config.Server.I18n.CookieName, Value: "de", Path: "/"}
	page := ts.do(t, http.MethodGet, "/users/security", nil, session, language)
	var storedLastActive any
	if err := ts.db.QueryRow(`SELECT last_active_at FROM user_sessions WHERE user_id = ?`, userID).Scan(&storedLastActive); err != nil {
		t.Fatalf("load session activity timestamp: %v", err)
	}
	lastActive := database.ScanTime(storedLastActive)
	zone, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`datetime="` + lastActive.UTC().Format(time.RFC3339) + `"`, lastActive.In(zone).Format("02.01.2006 15:04:05 MST")} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			var timeElements []string
			for _, line := range strings.Split(page.Body.String(), "\n") {
				if strings.Contains(line, "<time") {
					timeElements = append(timeElements, strings.TrimSpace(line))
				}
			}
			t.Fatalf("security page missing localized timestamp %q: status=%d times=%q", want, page.Code, timeElements)
		}
	}
}
