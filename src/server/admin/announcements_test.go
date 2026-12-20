package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestAnnouncementsAPIReadsReplacesAndValidatesConfiguration(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	auditCalls := 0
	h.auditContext = func(ctx context.Context, event, actor string, _ map[string]any, success bool) {
		identity, ok := middleware.AuthFromContext(ctx)
		if !ok || identity.Source != "mcp" || event != "config.updated" || !success {
			t.Fatalf("announcement audit context=%v identity=%+v event=%q actor=%q success=%t", ctx, identity, event, actor, success)
		}
		auditCalls++
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/announcements"
	call := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = middleware.WithAuthInfo(req, middleware.AuthInfo{Source: "mcp"})
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept-Language", "de")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	valid := `{"web":{"announcements":{"enabled":true,"messages":[{"id":"maintenance","type":"warning","title":"Maintenance","message":"Scheduled work","start":"2026-01-10T02:00:00Z","end":"2026-01-10T04:00:00Z","dismissible":true}]}}}`
	if response := call(http.MethodPatch, valid); response.Code != http.StatusOK {
		t.Fatalf("PATCH announcements = %d: %s", response.Code, response.Body.String())
	}
	if auditCalls != 1 {
		t.Fatalf("audit calls = %d, want one", auditCalls)
	}
	if !h.config.Web.Announcements.Enabled || len(h.config.Web.Announcements.Messages) != 1 || h.config.Web.Announcements.Messages[0].ID != "maintenance" {
		t.Fatalf("announcement config = %+v", h.config.Web.Announcements)
	}
	if _, err := os.Stat(h.config.Path()); err != nil {
		t.Fatalf("configuration was not persisted: %v", err)
	}
	if response := call(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `maintenance`) {
		t.Fatalf("GET announcements = %d: %s", response.Code, response.Body.String())
	}
	invalid := strings.Replace(valid, "maintenance", "", 1)
	if response := call(http.MethodPatch, invalid); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "ungültig") || strings.Contains(response.Body.String(), "requires an id") {
		t.Fatalf("invalid PATCH status = %d, want 422: %s", response.Code, response.Body.String())
	}
	if h.config.Web.Announcements.Messages[0].ID != "maintenance" {
		t.Fatal("invalid patch changed live configuration")
	}
}

func TestAnnouncementsAdminFormRendersAndSaves(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	h.config.Web.Announcements.Messages = []config.Announcement{{ID: "existing", Type: "info", Message: "Notice", Start: "2000-01-01T00:00:00Z", End: "2999-01-01T00:00:00Z"}}
	session := createAdmin(t, svc, setupToken)
	mux := h.Web()
	path := h.config.AdminBasePath() + "/announcements"
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.Header.Set("Accept-Language", "de")
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	mux.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Ankündigungen aktivieren") || !strings.Contains(page.Body.String(), "datetime-local") || !strings.Contains(page.Body.String(), `data-announcement-id="existing"`) || strings.Contains(page.Body.String(), "Publish messages across the public site") {
		t.Fatalf("GET announcements admin page = %d: %s", page.Code, page.Body.String())
	}
	form := url.Values{"enabled": {"on"}, "id": {"site-maintenance"}, "type": {"info"}, "title": {"Maintenance"}, "message": {"Planned work"}, "start": {"2026-01-10T02:00"}, "end": {"2026-01-10T04:00"}, "dismissible_0": {"on"}}
	post := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	saved := httptest.NewRecorder()
	mux.ServeHTTP(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST announcements = %d location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if len(h.config.Web.Announcements.Messages) != 1 || h.config.Web.Announcements.Messages[0].ID != "site-maintenance" || !h.config.Web.Announcements.Messages[0].Dismissible {
		t.Fatalf("saved announcements = %+v", h.config.Web.Announcements)
	}
}
