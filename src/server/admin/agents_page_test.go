package admin

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminAgentPagesRenderAndCreateOneTimeToken(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.isHTTPS = func(*http.Request) bool { return true }
	session := createAdmin(t, svc, setupToken)
	mux := h.Web()
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, req)
		return response
	}
	if page := request(http.MethodGet, h.config.AdminBasePath()+"/agents", ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "No agents have been registered") {
		t.Fatalf("agents page = %d %s", page.Code, page.Body.String())
	}
	if page := request(http.MethodGet, h.config.AdminBasePath()+"/agents/add", ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="tags"`) {
		t.Fatalf("agent add page = %d %s", page.Code, page.Body.String())
	}
	values := url.Values{"name": {"edge"}, "tags": {"production, dns"}}
	created := request(http.MethodPost, h.config.AdminBasePath()+"/agents/add", values.Encode())
	createdBody := html.UnescapeString(created.Body.String())
	if created.Code != http.StatusCreated || created.Header().Get("Cache-Control") != "no-store" || !strings.Contains(createdBody, "Agent token generated") || !strings.Contains(createdBody, "adm_") || !strings.Contains(createdBody, `printf '%s\n' 'adm_`) || !strings.Contains(createdBody, `--server 'https://example.com' --token-file -`) || !strings.Contains(createdBody, `| & 'redxt-agent.exe'`) || !strings.Contains(createdBody, `data-copy-target="agent-posix-command"`) || !strings.Contains(createdBody, `data-copy-target="agent-powershell-command"`) {
		t.Fatalf("agent creation page = %d %s", created.Code, created.Body.String())
	}
	agents, err := svc.ListAdminAgents(t.Context())
	if err != nil || len(agents) != 1 || agents[0].Name != "edge" || agents[0].Status != "pending" {
		t.Fatalf("agents after create = %#v, error = %v", agents, err)
	}
	rotated := request(http.MethodPost, h.config.AdminBasePath()+"/agents/edge/token", "")
	rotatedBody := html.UnescapeString(rotated.Body.String())
	if rotated.Code != http.StatusOK || rotated.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rotatedBody, "Agent token generated") || !strings.Contains(rotatedBody, `printf '%s\n' 'adm_`) || !strings.Contains(rotatedBody, `--server 'https://example.com' --token-file -`) || !strings.Contains(rotatedBody, `| & 'redxt-agent.exe'`) {
		t.Fatalf("agent token regeneration page = %d %s", rotated.Code, rotated.Body.String())
	}
	edit := url.Values{"name": {"edge-renamed"}, "tags": {"dns"}}
	updated := request(http.MethodPost, h.config.AdminBasePath()+"/agents/edge/edit", edit.Encode())
	if updated.Code != http.StatusSeeOther || updated.Header().Get("Location") != h.config.AdminBasePath()+"/agents/edge-renamed" {
		t.Fatalf("agent update redirect = %d %q", updated.Code, updated.Header().Get("Location"))
	}
	detail := request(http.MethodGet, h.config.AdminBasePath()+"/agents/edge-renamed", "")
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "edge") || !strings.Contains(detail.Body.String(), "Pending") {
		t.Fatalf("agent detail page = %d %s", detail.Code, detail.Body.String())
	}
	if denied := request(http.MethodPost, h.config.AdminBasePath()+"/agents/edge-renamed/delete", ""); denied.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed agent removal status = %d body=%s", denied.Code, denied.Body.String())
	}
	removed := request(http.MethodPost, h.config.AdminBasePath()+"/agents/edge-renamed/delete", "confirm=1")
	if removed.Code != http.StatusSeeOther {
		t.Fatalf("confirmed agent removal = %d %s", removed.Code, removed.Body.String())
	}
	agents, err = svc.ListAdminAgents(t.Context())
	if err != nil || len(agents) != 0 {
		t.Fatalf("agents after removal = %#v, error = %v", agents, err)
	}
}
