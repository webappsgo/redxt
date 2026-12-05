package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminAgentAPIRegistrationHeartbeatReportAndScope(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	createAdmin(t, svc, setupToken)
	admin, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatalf("PrimaryAdmin: %v", err)
	}
	accountToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	_, err = database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope)
		 VALUES (?, ?, 'agent-test-account', ?, ?, ?)`, string(security.OwnerAdmin), admin.ID,
		security.HashToken(accountToken), security.TokenPrefixDisplay(accountToken), string(security.ScopeGlobal))
	if err != nil {
		t.Fatalf("insert account token: %v", err)
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/agents"
	call := func(method, path, bearer, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	created := call(http.MethodPost, base, accountToken, `{"name":"edge"}`)
	if created.Code != http.StatusOK || created.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST agent token: status=%d body=%s", created.Code, created.Body.String())
	}
	var tokenResult struct {
		Data struct {
			Token   string `json:"token"`
			Scope   string `json:"scope"`
			AgentID string `json:"agent_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &tokenResult); err != nil || tokenResult.Data.Token == "" || tokenResult.Data.Scope != "agent" || tokenResult.Data.AgentID == "" {
		t.Fatalf("agent token response=%s error=%v", created.Body.String(), err)
	}
	registration := `{"hostname":"edge-01.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60,"tags":["production"],"display_name":"edge-01"}`
	registered := call(http.MethodPost, base+"/register", tokenResult.Data.Token, registration)
	if registered.Code != http.StatusOK || !strings.Contains(registered.Body.String(), `"scope": "admin"`) {
		t.Fatalf("POST register: status=%d body=%s", registered.Code, registered.Body.String())
	}
	if second := call(http.MethodPost, base+"/register", tokenResult.Data.Token, registration); second.Code != http.StatusConflict {
		t.Fatalf("second registration status=%d body=%s, want 409", second.Code, second.Body.String())
	}
	heartbeat := call(http.MethodPost, base+"/heartbeat", tokenResult.Data.Token, `{"uptime_seconds":30,"interval_seconds":45,"version":"1.0.1"}`)
	if heartbeat.Code != http.StatusOK || !strings.Contains(heartbeat.Body.String(), `"status": "online"`) {
		t.Fatalf("POST heartbeat: status=%d body=%s", heartbeat.Code, heartbeat.Body.String())
	}
	report := call(http.MethodPost, base+"/report", tokenResult.Data.Token,
		`{"samples":[{"recorded_at":"2026-01-02T03:04:05Z","cpu_percent":12.5,"custom_metrics":{"dns_queries":7}}]}`)
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), `"accepted": 1`) {
		t.Fatalf("POST report: status=%d body=%s", report.Code, report.Body.String())
	}
	if agents := call(http.MethodGet, base, accountToken, ""); agents.Code != http.StatusOK || !strings.Contains(agents.Body.String(), "edge-01") {
		t.Fatalf("GET agents: status=%d body=%s", agents.Code, agents.Body.String())
	}
	var listResult struct {
		Data struct {
			Agents []struct {
				ID   string `json:"agent_id"`
				Name string `json:"name"`
			} `json:"agents"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(agentsBody(api, base, accountToken)), &listResult); err != nil || len(listResult.Data.Agents) != 1 {
		t.Fatalf("decode agent list: %#v, error=%v", listResult, err)
	}
	agentID := listResult.Data.Agents[0].ID
	agentName := listResult.Data.Agents[0].Name
	if detail := call(http.MethodGet, base+"/"+agentName, accountToken, ""); detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), agentID) {
		t.Fatalf("GET agent: status=%d body=%s", detail.Code, detail.Body.String())
	}
	if metrics := call(http.MethodGet, base+"/"+agentName+"/metrics?limit=10", accountToken, ""); metrics.Code != http.StatusOK || !strings.Contains(metrics.Body.String(), "samples") {
		t.Fatalf("GET agent metrics: status=%d body=%s", metrics.Code, metrics.Body.String())
	}
	if updated := call(http.MethodPatch, base+"/"+agentName, accountToken, `{"name":"edge-renamed","tags":["dns"]}`); updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "edge-renamed") {
		t.Fatalf("PATCH agent: status=%d body=%s", updated.Code, updated.Body.String())
	}
	agentName = "edge-renamed"
	rotated := call(http.MethodPost, base+"/"+agentName+"/token", accountToken, "")
	var newToken struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if rotated.Code != http.StatusOK || rotated.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(rotated.Body.Bytes(), &newToken) != nil || newToken.Data.Token == "" {
		t.Fatalf("POST token regeneration: status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	if old := call(http.MethodPost, base+"/heartbeat", tokenResult.Data.Token, `{"uptime_seconds":31,"interval_seconds":45}`); old.Code != http.StatusUnauthorized {
		t.Fatalf("old token heartbeat status=%d body=%s, want 401", old.Code, old.Body.String())
	}
	if removed := call(http.MethodDelete, base+"/"+agentName, accountToken, ""); removed.Code != http.StatusOK {
		t.Fatalf("DELETE agent: status=%d body=%s", removed.Code, removed.Body.String())
	}
	if forbidden := call(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/ssl", tokenResult.Data.Token, ""); forbidden.Code != http.StatusUnauthorized {
		t.Fatalf("agent token used on SSL API: status=%d body=%s, want 401", forbidden.Code, forbidden.Body.String())
	}
}

func agentsBody(api http.Handler, base, token string) string {
	req := httptest.NewRequest(http.MethodGet, base, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	return response.Body.String()
}
