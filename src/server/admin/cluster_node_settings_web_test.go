package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestClusterNodeSettingsPageRendersAndPersistsIdentity(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, setupToken)
	h.validateClusterPublicURL = func(_ context.Context, raw string) error {
		if raw != "https://node.example.com" {
			t.Errorf("validated public URL = %q", raw)
		}
		return nil
	}
	pageRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/nodes/settings", nil)
	pageRequest.Header.Set("Accept-Language", "de")
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	h.Web().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="csrf_token"`) || !strings.Contains(page.Body.String(), `name="public_url"`) || !strings.Contains(page.Body.String(), "Clusternode-Einstellungen") || !strings.Contains(page.Body.String(), "Anzeigename") || strings.Contains(page.Body.String(), "Set the identity this node publishes") {
		t.Fatalf("node settings page response = %d, body %s", page.Code, page.Body.String())
	}
	form := url.Values{
		"node_id":      {h.config.Server.Cluster.NodeID},
		"display_name": {"East Coast"},
		"public_url":   {"https://node.example.com"},
	}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/nodes/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != h.config.AdminBasePath()+"/nodes/settings?saved=1" {
		t.Fatalf("save node settings response = %d, location %q, body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if h.config.Server.Cluster.DisplayName != "East Coast" || h.config.Server.Cluster.PublicURL != "https://node.example.com" {
		t.Fatalf("saved node identity = %+v", h.config.Server.Cluster)
	}
}
