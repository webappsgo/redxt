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
	_, err = svc.RegisterAdminAgent(t.Context(), agents[0].TokenID, AgentRegistration{
		Hostname: "edge.example.test", OS: "linux", Arch: "amd64", Version: "1.0.0",
		IntervalSeconds: 60, DisplayName: "edge",
	}, "8.8.4.4")
	if err != nil {
		t.Fatalf("register agent for address display: %v", err)
	}
	_, err = svc.HeartbeatAdminAgent(t.Context(), agents[0].TokenID, AgentHeartbeat{
		UptimeSeconds: 60, IntervalSeconds: 60, Version: "1.0.0",
		NetworkAddresses: []string{"192.168.2.10", "2001:db8:2::10"},
		PublicAddresses:  []string{"8.8.8.8", "2606:4700:4700::1111"},
	}, "8.8.4.4")
	if err != nil {
		t.Fatalf("report agent addresses: %v", err)
	}
	h.publicURLs.SetPublicIPs("1.1.1.1", "2606:4700:4700::1111")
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
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "edge") || !strings.Contains(detail.Body.String(), "8.8.4.4") || !strings.Contains(detail.Body.String(), "192.168.2.10") || !strings.Contains(detail.Body.String(), "2001:db8:2::10") || !strings.Contains(detail.Body.String(), "8.8.8.8") || !strings.Contains(detail.Body.String(), "2606:4700:4700::1111") || !strings.Contains(detail.Body.String(), "1.1.1.1") || !strings.Contains(detail.Body.String(), "less likely that the server and agent share a subnet") || !strings.Contains(detail.Body.String(), "does not prove whether their local interfaces share a subnet or link") {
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

func TestAdminAgentMetricDisplayUsesLocaleFormatting(t *testing.T) {
	percent, load := 12.5, 0.5
	bytes := int64(1024)
	if got := formatAgentPercent(&percent, "de"); got != "12,5%" {
		t.Errorf("formatAgentPercent() = %q, want %q", got, "12,5%")
	}
	if got := formatAgentBytes(&bytes, "de"); got != "1 Kilobyte" {
		t.Errorf("formatAgentBytes() = %q, want %q", got, "1 Kilobyte")
	}
	if got := formatAgentLoad("de", &load, nil, &percent); got != "0,5 / — / 12,5" {
		t.Errorf("formatAgentLoad() = %q, want %q", got, "0,5 / — / 12,5")
	}
	if got := formatAgentPercent(nil, "de"); got != "—" {
		t.Errorf("missing percentage = %q, want em dash", got)
	}
}
