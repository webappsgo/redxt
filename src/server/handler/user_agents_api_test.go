package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestUserAgentAPIUsesAccountAndAgentScopes(t *testing.T) {
	ts := newTestServer(t)
	if ts.handler.IsPublicPath(ts.base + "/users/agents") {
		t.Fatal("user agent management API is classified as a public vanity profile")
	}
	ownerSession := ts.account(t, "personal-agent-owner")
	otherSession := ts.account(t, "personal-agent-other")

	serverDB, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err := database.EnsureServerSchema(context.Background(), serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	ts.handler.admin = admin.NewService(ts.db, serverDB)
	signingKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatalf("GenerateAgentSigningKey: %v", err)
	}
	ts.handler.config.Server.Agents.SigningKey = signingKey

	web := middleware.CSRF(middleware.CSRFOptions{
		SelfOrigin: func(*http.Request) string { return "https://example.test" },
		Secrets:    func() []security.Secret { return middleware.CSRFSecrets(ts.serverDB, time.Now()) },
	})(ts.mux)
	pageRequest := httptest.NewRequest(http.MethodGet, "/users/agents", nil)
	pageRequest.AddCookie(ownerSession)
	pageResponse := httptest.NewRecorder()
	web.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="csrf_token" value="`) {
		t.Fatalf("user agent page status/CSRF field = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	var csrfCookie *http.Cookie
	for _, cookie := range pageResponse.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil || !strings.Contains(pageResponse.Body.String(), `name="csrf_token" value="`+csrfCookie.Value+`"`) {
		t.Fatalf("user agent page did not pair its form token with the CSRF cookie")
	}
	csrfRequest := httptest.NewRequest(http.MethodPost, "/users/agents", strings.NewReader("name=forged"))
	csrfRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfRequest.Header.Set("Origin", "https://attacker.example")
	csrfRequest.AddCookie(ownerSession)
	csrfRequest.AddCookie(csrfCookie)
	csrfResponse := httptest.NewRecorder()
	web.ServeHTTP(csrfResponse, csrfRequest)
	if csrfResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-site user agent form without a token status = %d, want 403", csrfResponse.Code)
	}
	createForm := url.Values{"csrf_token": {csrfCookie.Value}, "name": {"web-agent"}, "zone_scope": {"all"}}
	createRequest := httptest.NewRequest(http.MethodPost, "/users/agents", strings.NewReader(createForm.Encode()))
	createRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createRequest.Header.Set("Origin", "https://example.test")
	createRequest.AddCookie(ownerSession)
	createRequest.AddCookie(csrfCookie)
	createResponse := httptest.NewRecorder()
	web.ServeHTTP(createResponse, createRequest)
	if createResponse.Code != http.StatusSeeOther {
		t.Fatalf("user agent enrollment status = %d: %s", createResponse.Code, createResponse.Body.String())
	}
	var tokenViewCookie *http.Cookie
	for _, cookie := range createResponse.Result().Cookies() {
		if cookie.Name == userAgentTokenViewCookieName {
			tokenViewCookie = cookie
		}
	}
	if tokenViewCookie == nil || tokenViewCookie.Value == "" {
		t.Fatal("user agent enrollment did not issue its one-time token-view cookie")
	}
	viewRequest := httptest.NewRequest(http.MethodGet, createResponse.Header().Get("Location"), nil)
	viewRequest.AddCookie(ownerSession)
	viewRequest.AddCookie(tokenViewCookie)
	viewResponse := httptest.NewRecorder()
	web.ServeHTTP(viewResponse, viewRequest)
	if viewResponse.Code != http.StatusOK || !strings.Contains(viewResponse.Body.String(), `class="api-token long-string"`) {
		t.Fatalf("new agent page status/body = %d/%s", viewResponse.Code, viewResponse.Body.String())
	}
	replayedView := httptest.NewRecorder()
	web.ServeHTTP(replayedView, viewRequest)
	if replayedView.Code != http.StatusOK || strings.Contains(replayedView.Body.String(), `class="api-token long-string"`) {
		t.Fatalf("one-time user agent token was available on a second page view: %d", replayedView.Code)
	}

	createdResponse := doUserAgentJSON(ts, http.MethodPost, ts.base+"/users/agents", `{"name":"home-dns","zone_scope":"all","registration_window":"1h"}`, ownerSession, "")
	if createdResponse.Code != http.StatusCreated {
		t.Fatalf("create user agent status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var created struct {
		Data struct {
			Agent struct {
				ID string `json:"agent_id"`
			} `json:"agent"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.Data.Agent.ID == "" || !strings.HasPrefix(created.Data.Token, security.PrefixUser) {
		t.Fatalf("created agent response omitted owner-scoped identity or one-time credential: %#v", created.Data)
	}

	listResponse := doUserAgentJSON(ts, http.MethodGet, ts.base+"/users/agents", "", ownerSession, "")
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), created.Data.Agent.ID) {
		t.Fatalf("owner agent list status/body = %d/%s", listResponse.Code, listResponse.Body.String())
	}
	var listBody struct {
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(listResponse.Body.Bytes(), &listBody); err != nil || listBody.Pagination.Page != 1 || listBody.Pagination.Limit != 250 || listBody.Pagination.Total != 2 || listBody.Pagination.Pages != 1 {
		t.Fatalf("owner agent list pagination = %+v, decode error = %v", listBody.Pagination, err)
	}
	wrongOwner := doUserAgentJSON(ts, http.MethodGet, ts.base+"/users/agents/"+created.Data.Agent.ID, "", otherSession, "")
	if wrongOwner.Code != http.StatusNotFound {
		t.Fatalf("cross-user agent read status = %d, want 404: %s", wrongOwner.Code, wrongOwner.Body.String())
	}
	agentManagement := doUserAgentJSON(ts, http.MethodGet, ts.base+"/users/agents", "", nil, created.Data.Token)
	if agentManagement.Code != http.StatusForbidden {
		t.Fatalf("agent token management access status = %d, want 403: %s", agentManagement.Code, agentManagement.Body.String())
	}

	registered := doUserAgentJSON(ts, http.MethodPost, ts.base+"/users/agents/register", `{"hostname":"home.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60}`, nil, created.Data.Token)
	if registered.Code != http.StatusOK || registered.Header().Get("X-Redxt-Agent-Signing-Key-ID") == "" {
		t.Fatalf("agent registration status/headers = %d/%v: %s", registered.Code, registered.Header(), registered.Body.String())
	}
	ts.handler.publicURLs.SetPublicIPs("1.1.1.1", "2606:4700:4700::1111")
	heartbeat := doUserAgentJSON(ts, http.MethodPost, ts.base+"/users/agents/heartbeat", `{"uptime_seconds":60,"interval_seconds":60,"version":"1.0.0","network_addresses":["192.168.2.10"],"public_addresses":["8.8.8.8"]}`, nil, created.Data.Token)
	if heartbeat.Code != http.StatusOK {
		t.Fatalf("agent heartbeat status/body = %d/%s", heartbeat.Code, heartbeat.Body.String())
	}
	// Rebuild the service with the server database so DHCP scope validation can
	// authorize the enrolled personal agent before queuing its relay policy.
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cipher, err := security.NewCipher(encryptionKey, 1)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	serviceWithAgentDB, err := service.New(service.Options{
		Store: store.New(ts.db), ServerDB: serverDB, Config: ts.handler.config,
		Cipher: cipher, DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("service.New with agent registry: %v", err)
	}
	ts.handler.svc, ts.svc = serviceWithAgentDB, serviceWithAgentDB
	var organizationSlug string
	if err := ts.db.QueryRow(`SELECT slug FROM organizations WHERE owner_id = (SELECT id FROM users WHERE username = ?) AND personal = 1`, "personal-agent-owner").Scan(&organizationSlug); err != nil {
		t.Fatalf("read personal organization slug: %v", err)
	}
	scopeBody := `{"family":"ipv4","subnet":"192.168.2.0/24","pool_start":"192.168.2.20","pool_end":"192.168.2.30","relay":{"assignments":[{"agent_id":"` + created.Data.Agent.ID + `","site_id":"remote-site-a","interface_name":"eth0"}]}}`
	scopeResponse := doOrgDHCPJSON(ts, http.MethodPost, ts.base+"/orgs/"+organizationSlug+"/dhcp/scopes", scopeBody, ownerSession)
	if scopeResponse.Code != http.StatusOK {
		t.Fatalf("create relay scope status/body = %d/%s", scopeResponse.Code, scopeResponse.Body.String())
	}
	var scopeResult struct {
		Data store.OrgDHCPScope `json:"data"`
	}
	if err := json.Unmarshal(scopeResponse.Body.Bytes(), &scopeResult); err != nil || scopeResult.Data.ID < 1 {
		t.Fatalf("decode relay scope response: id=%d error=%v", scopeResult.Data.ID, err)
	}
	policies := doUserAgentJSON(ts, http.MethodGet, ts.base+"/users/agents/policy?after_seq=0", "", nil, created.Data.Token)
	if policies.Code != http.StatusOK {
		t.Fatalf("poll signed agent policy status/body = %d/%s", policies.Code, policies.Body.String())
	}
	publicKey, kid, err := security.AgentSigningPublicKey(signingKey)
	if err != nil {
		t.Fatalf("AgentSigningPublicKey: %v", err)
	}
	var policyResponse struct {
		Data []security.SignedAgentInstruction `json:"data"`
	}
	if err := json.Unmarshal(policies.Body.Bytes(), &policyResponse); err != nil {
		t.Fatalf("decode signed agent policies: %v", err)
	}
	trustedKeys := map[string]string{kid: base64.RawURLEncoding.EncodeToString(publicKey)}
	var relayPayload struct {
		AgentID  string `json:"agent_id"`
		Sequence uint64 `json:"seq"`
		Type     string `json:"type"`
		Body     struct {
			Assignments []struct {
				ScopeID       int64  `json:"scope_id"`
				Family        string `json:"family"`
				Subnet        string `json:"subnet"`
				SiteID        string `json:"site_id"`
				InterfaceName string `json:"interface_name"`
			} `json:"assignments"`
		} `json:"body"`
	}
	foundRelayPolicy := false
	for _, envelope := range policyResponse.Data {
		payload, err := security.VerifyAgentInstruction(envelope, trustedKeys)
		if err != nil {
			t.Fatalf("verify delivered agent policy: %v", err)
		}
		var metadata struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(payload, &metadata); err != nil {
			t.Fatalf("decode delivered policy metadata: %v", err)
		}
		if metadata.Type != "dhcp.relay" {
			continue
		}
		if err := json.Unmarshal(payload, &relayPayload); err != nil {
			t.Fatalf("decode signed DHCP relay policy: %v", err)
		}
		foundRelayPolicy = true
		break
	}
	if !foundRelayPolicy || relayPayload.AgentID != created.Data.Agent.ID || relayPayload.Sequence == 0 || len(relayPayload.Body.Assignments) != 1 {
		t.Fatalf("signed relay policy missing exact agent assignment: %+v", relayPayload)
	}
	assignment := relayPayload.Body.Assignments[0]
	if assignment.ScopeID != scopeResult.Data.ID || assignment.Family != "ipv4" || assignment.Subnet != "192.168.2.0/24" || assignment.SiteID != "remote-site-a" || assignment.InterfaceName != "eth0" {
		t.Fatalf("signed relay assignment = %+v", assignment)
	}
	agentPageRequest := httptest.NewRequest(http.MethodGet, "/users/agents/"+created.Data.Agent.ID, nil)
	agentPageRequest.Host = "redxt-example.onion"
	agentPageRequest.Header.Set("Accept", "text/html")
	agentPageRequest.AddCookie(ownerSession)
	agentPageResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(agentPageResponse, agentPageRequest)
	if agentPageResponse.Code != http.StatusOK || !strings.Contains(agentPageResponse.Body.String(), "UTC") || !strings.Contains(agentPageResponse.Body.String(), `<time datetime="`) || !strings.Contains(agentPageResponse.Body.String(), "192.168.2.10") || !strings.Contains(agentPageResponse.Body.String(), "8.8.8.8") || !strings.Contains(agentPageResponse.Body.String(), "1.1.1.1") || !strings.Contains(agentPageResponse.Body.String(), "does not prove whether their local interfaces share a subnet or link") {
		t.Fatalf("Tor user-agent page status/body = %d/%s; want localized time and reported interface/public addresses", agentPageResponse.Code, agentPageResponse.Body.String())
	}
	agentListRequest := httptest.NewRequest(http.MethodGet, "/users/agents", nil)
	agentListRequest.Header.Set("Accept", "text/html")
	agentListRequest.AddCookie(ownerSession)
	agentListResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(agentListResponse, agentListRequest)
	if agentListResponse.Code != http.StatusOK || !strings.Contains(agentListResponse.Body.String(), `<time datetime="`) {
		t.Fatalf("user-agent list should render a machine-readable last-seen time: status=%d body=%s", agentListResponse.Code, agentListResponse.Body.String())
	}
}

func doUserAgentJSON(ts *testServer, method, path, body string, session *http.Cookie, bearer string) *httptest.ResponseRecorder {
	var request *http.Request
	if body == "" {
		request = httptest.NewRequest(method, path, nil)
	} else {
		request = httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json")
	if session != nil {
		request.AddCookie(session)
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	return response
}
