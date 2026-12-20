package handler

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestOrgAgentTokenScopeAllowsAgentProtocolOnly(t *testing.T) {
	var registration, list, heartbeat, report, policy = false, false, false, false, false
	for _, route := range apiRoutes() {
		switch route.op.ID {
		case "orgs.agents.register":
			registration = tokenScopeAllows(route.op, middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "org"})
		case "orgs.agents.list":
			list = tokenScopeAllows(route.op, middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "org"})
		case "orgs.agents.heartbeat":
			heartbeat = tokenScopeAllows(route.op, middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "org"})
		case "orgs.agents.report":
			report = tokenScopeAllows(route.op, middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "org"})
		case "orgs.agents.policy":
			policy = tokenScopeAllows(route.op, middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "org"})
		}
	}
	if !registration {
		t.Fatal("org agent token cannot register")
	}
	if list || !heartbeat || !report || !policy {
		t.Fatalf("agent token protocol access = list:%t heartbeat:%t report:%t policy:%t", list, heartbeat, report, policy)
	}
	if tokenScopeAllows(apiRouteByID(t, "orgs.agents.register").op, middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "user"}) {
		t.Fatal("user agent token was allowed on the org registration route")
	}
}

func TestUserAgentRoutesAndTokenScopes(t *testing.T) {
	info := middleware.AuthInfo{TokenScope: "agent", TokenOwnerType: "user"}
	wantAllowed := map[string]bool{
		"users.agents.register":  true,
		"users.agents.heartbeat": true,
		"users.agents.report":    true,
		"users.agents.policy":    true,
	}
	for _, id := range []string{
		"users.agents.list", "users.agents.create", "users.agents.register", "users.agents.heartbeat",
		"users.agents.report", "users.agents.policy", "users.agents.read", "users.agents.metrics",
		"users.agents.token.rotate", "users.agents.update", "users.agents.delete",
	} {
		route := apiRouteByID(t, id)
		if got := tokenScopeAllows(route.op, info); got != wantAllowed[id] {
			t.Errorf("user agent token access to %s = %t, want %t", id, got, wantAllowed[id])
		}
		if route.op.Path == "" || route.op.Auth != "bearer" {
			t.Errorf("user agent operation %s lacks its route or bearer auth contract: %+v", id, route.op)
		}
	}
	orgRegistration := apiRouteByID(t, "orgs.agents.register").op
	if tokenScopeAllows(orgRegistration, info) {
		t.Fatal("user agent token can register on an organization route")
	}
	account := middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}
	for _, id := range []string{"users.agents.list", "users.agents.create", "users.agents.read", "users.agents.metrics", "users.agents.token.rotate", "users.agents.update", "users.agents.delete"} {
		if !tokenScopeAllows(apiRouteByID(t, id).op, account) {
			t.Errorf("user account token cannot access management route %s", id)
		}
	}
}

func TestOrgAgentConnectionCommandUsesTrustedHTTPSOrigin(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.BaseURL = "/redxt"
	h := &Handler{config: cfg, resolveOrigin: func(*http.Request) (string, string) {
		return "https", "https://public.example"
	}}
	request := httptest.NewRequest(http.MethodPost, "https://internal.example/api/v1/orgs/acme/agents", nil)
	if got := orgAgentConnectionURL(h, request); got != "https://public.example/redxt" {
		t.Fatalf("orgAgentConnectionURL() = %q", got)
	}
	h.resolveOrigin = func(*http.Request) (string, string) { return "http", "http://public.example" }
	if got := orgAgentConnectionURL(h, request); got != "" {
		t.Fatalf("orgAgentConnectionURL() accepted an insecure origin: %q", got)
	}
}

func TestVerifierResolvesOrganizationAgentCredential(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	var userID, orgID int64
	if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&userID)
	}, `INSERT INTO users (username,email,password_hash) VALUES ('agent-owner','agent-owner@example.test','hash') RETURNING id`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&orgID)
	}, `INSERT INTO organizations (slug,name,owner_id) VALUES ('agent-team','Agent Team',?) RETURNING id`, userID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	token, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	var tokenID int64
	if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&tokenID)
	}, `INSERT INTO tokens (owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id,role,org_id)
	 VALUES ('org',?,'agent:test',?,?,?,'agent','agent-test','viewer',?) RETURNING id`,
		orgID, security.HashToken(token), security.TokenPrefixDisplay(token), security.TokenLast4(token), orgID); err != nil {
		t.Fatalf("insert agent token: %v", err)
	}
	identity, ok := NewVerifier(ts.svc, ts.handler.SessionCookieName()).VerifyToken(ctx, token, "Authorization Bearer")
	if !ok || identity.Kind != middleware.SubjectService || identity.Subject != strconv.FormatInt(orgID, 10) || identity.TokenOwnerType != "org" || identity.TokenScope != "agent" || identity.TokenID != tokenID {
		t.Fatalf("verified agent identity = %#v, ok=%t", identity, ok)
	}
	if !tokenScopeAllows(apiRouteByID(t, "orgs.agents.register").op, identity) {
		t.Fatal("org agent credential cannot access its registration operation")
	}
}

func TestVerifierResolvesAdminAndOrganizationBearerCredentials(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	var userID, orgID, adminID int64
	if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&userID)
	}, `INSERT INTO users (username,email,password_hash) VALUES ('mcp-org-owner','mcp-org-owner@example.test','hash') RETURNING id`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&orgID)
	}, `INSERT INTO organizations (slug,name,owner_id) VALUES ('mcp-org','MCP Org',?) RETURNING id`, userID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&adminID)
	}, `INSERT INTO admins (username,password_hash) VALUES ('mcp-admin','hash') RETURNING id`); err != nil {
		t.Fatalf("insert admin: %v", err)
	}

	for _, owner := range []struct {
		name, ownerType string
		ownerID         int64
		kind            string
	}{
		{name: "organization", ownerType: string(security.OwnerOrg), ownerID: orgID, kind: middleware.SubjectOrganization},
		{name: "admin", ownerType: string(security.OwnerAdmin), ownerID: adminID, kind: middleware.SubjectAdmin},
	} {
		t.Run(owner.name, func(t *testing.T) {
			prefix := security.PrefixOrg
			if owner.ownerType == string(security.OwnerAdmin) {
				prefix = security.PrefixAdmin
			}
			secret, err := security.GenerateToken(prefix)
			if err != nil {
				t.Fatalf("GenerateToken: %v", err)
			}
			var tokenID int64
			if err := database.QueryRowContext(ctx, ts.db, database.TimeoutSimple, func(row *sql.Row) error {
				return row.Scan(&tokenID)
			}, `INSERT INTO tokens (owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,role)
			 VALUES (?,?,?,?,?,?, 'read','viewer') RETURNING id`, owner.ownerType, owner.ownerID, "mcp-client", security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret)); err != nil {
				t.Fatalf("insert token: %v", err)
			}
			identity, ok := NewVerifier(ts.svc, ts.handler.SessionCookieName()).VerifyToken(ctx, secret, "mcp")
			if !ok || identity.Kind != owner.kind || identity.Subject != strconv.FormatInt(owner.ownerID, 10) || identity.TokenOwnerType != owner.ownerType || identity.TokenScope != "read" || identity.TokenID != tokenID {
				t.Fatalf("verified identity = %#v, ok=%t", identity, ok)
			}
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpProtocolVersion + `"}}`
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+secret)
			req.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
			req.Header.Set("Mcp-Method", "tools/list")
			rec := httptest.NewRecorder()
			ts.mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"data.search"`) {
				t.Fatalf("MCP tools/list for %s token = %d %s", owner.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func apiRouteByID(t *testing.T, id string) apiRoute {
	t.Helper()
	for _, route := range apiRoutes() {
		if route.op.ID == id {
			return route
		}
	}
	t.Fatalf("API route %q is not registered", id)
	return apiRoute{}
}
