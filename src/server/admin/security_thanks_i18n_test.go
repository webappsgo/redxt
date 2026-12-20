package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityThanksPageLocalizesCalendarDatesAndPreservesISOValue(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.securityDB = svc.serverDB
	session := createAdmin(t, svc, setupToken)
	if _, err := svc.serverDB.Exec(`INSERT INTO security_thanks (tracking_id, credit, severity, disclosed_on) VALUES (?, ?, ?, ?)`, "report-locale", "Security researcher", "high", "2026-01-05"); err != nil {
		t.Fatalf("insert acknowledgment: %v", err)
	}
	admin, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/thanks", nil)
		req.Header.Set("Accept-Language", "de")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, req)
		return response
	}
	response := request()
	for _, want := range []string{`datetime="2026-01-05"`, "05.01.2026"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Fatalf("German acknowledgment page missing %q: status=%d body=%s", want, response.Code, response.Body.String())
		}
	}
	if err := svc.SavePreferences(context.Background(), admin.ID, Preferences{Theme: "auto", FontSize: "medium", DateFormat: "MM/DD/YYYY", TimeFormat: "auto"}); err != nil {
		t.Fatalf("SavePreferences: %v", err)
	}
	response = request()
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `datetime="2026-01-05">01/05/2026</time>`) {
		t.Fatalf("admin date override not applied: status=%d body=%s", response.Code, response.Body.String())
	}
}
