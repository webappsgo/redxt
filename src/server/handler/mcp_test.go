package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/swagger"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestMCPValidatesTransportAndDispatchesRegisteredTools(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "mcp-user")
	created := ts.do(t, http.MethodPost, "/orgs", url.Values{"slug": {"mcp-team"}, "name": {"MCP Team"}}, session)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create organization: %d %s", created.Code, created.Body.String())
	}
	account, _, err := ts.svc.ResolveSession(context.Background(), session.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "mcp-team", account.ID)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ts.svc.IssueToken(context.Background(), account.ID, service.IssueTokenInput{
		Name: "mcp-client", OrgID: access.Org.ID, Scope: "read",
	})
	if err != nil {
		t.Fatal(err)
	}
	dispatchObserved := false
	ts.handler.SetMCPDispatchMiddleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dispatchObserved = true
			if _, err := r.Cookie(ts.handler.sessionCookie()); err == nil {
				t.Error("MCP dispatch retained a browser session cookie")
			}
			if info, ok := middleware.AuthFromContext(r.Context()); !ok || info.Source != "mcp" {
				t.Errorf("MCP dispatch identity = %+v, %t; want source mcp", info, ok)
			}
			next.ServeHTTP(w, r)
		})
	})
	writeRequest := httptest.NewRequest(http.MethodPatch, ts.base+"/users", strings.NewReader(`{"display_name":"Changed"}`))
	writeRequest.Header.Set("Authorization", "Bearer "+issued.Secret)
	writeRequest.Header.Set("Content-Type", "application/json")
	writeResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(writeResponse, writeRequest)
	if writeResponse.Code != http.StatusForbidden || writeResponse.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
		t.Fatalf("read token write response = %d headers=%v body=%s", writeResponse.Code, writeResponse.Header(), writeResponse.Body.String())
	}

	call := func(method, path, protocol, mcpMethod, mcpName, origin, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+issued.Secret)
		req.AddCookie(&http.Cookie{Name: ts.handler.sessionCookie(), Value: "ambient-session"})
		if protocol != "" {
			req.Header.Set("MCP-Protocol-Version", protocol)
		}
		if mcpMethod != "" {
			req.Header.Set("Mcp-Method", mcpMethod)
		}
		if mcpName != "" {
			req.Header.Set("Mcp-Name", mcpName)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		ts.mux.ServeHTTP(rec, req)
		return rec
	}

	unauthorized := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	unauthorized.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	unauthorized.Header.Set("Mcp-Method", "tools/list")
	unauthorizedRec := httptest.NewRecorder()
	ts.mux.ServeHTTP(unauthorizedRec, unauthorized)
	if unauthorizedRec.Code != http.StatusUnauthorized || unauthorizedRec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("missing bearer response = %d headers=%v body=%s", unauthorizedRec.Code, unauthorizedRec.Header(), unauthorizedRec.Body.String())
	}
	jsonRPCUnauthorized := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"auth-check","method":"tools/list"}`))
	jsonRPCUnauthorizedRec := httptest.NewRecorder()
	ts.mux.ServeHTTP(jsonRPCUnauthorizedRec, jsonRPCUnauthorized)
	if jsonRPCUnauthorizedRec.Code != http.StatusUnauthorized || !strings.Contains(jsonRPCUnauthorizedRec.Body.String(), `"jsonrpc":"2.0"`) || !strings.Contains(jsonRPCUnauthorizedRec.Body.String(), `"id":"auth-check"`) {
		t.Fatalf("valid unauthenticated JSON-RPC response = %d %s", jsonRPCUnauthorizedRec.Code, jsonRPCUnauthorizedRec.Body.String())
	}

	unsupported := call(http.MethodPost, "/api/mcp", "old-version", "tools/list", "", "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if unsupported.Code != http.StatusBadRequest || !strings.Contains(unsupported.Body.String(), mcpProtocolVersion) {
		t.Fatalf("unsupported protocol response = %d %s", unsupported.Code, unsupported.Body.String())
	}

	badHeader := call(http.MethodPost, "/mcp", mcpProtocolVersion, "tools/call", "wrong", "", `{"jsonrpc":"2.0","id":2,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if badHeader.Code != http.StatusBadRequest || !strings.Contains(badHeader.Body.String(), "-32020") {
		t.Fatalf("header mismatch response = %d %s", badHeader.Code, badHeader.Body.String())
	}

	unsupportedWithoutName := call(http.MethodPost, "/mcp", mcpProtocolVersion, "resources/read", "", "", `{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"redxt://zones"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if unsupportedWithoutName.Code != http.StatusBadRequest || !strings.Contains(unsupportedWithoutName.Body.String(), "-32020") {
		t.Fatalf("unsupported method without Mcp-Name = %d %s; header validation must precede method lookup", unsupportedWithoutName.Code, unsupportedWithoutName.Body.String())
	}
	unsupportedWithName := call(http.MethodPost, "/mcp", mcpProtocolVersion, "resources/read", "redxt://zones", "", `{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"redxt://zones"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if unsupportedWithName.Code != http.StatusNotFound || !strings.Contains(unsupportedWithName.Body.String(), "-32601") {
		t.Fatalf("unsupported method with valid Mcp-Name = %d %s", unsupportedWithName.Code, unsupportedWithName.Body.String())
	}

	listed := call(http.MethodPost, "/mcp", mcpProtocolVersion, "tools/list", "", "", `{"jsonrpc":"2.0","id":3,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"name":"users.me"`) || strings.Contains(listed.Body.String(), `"name":"users.profile.update"`) || strings.Contains(listed.Body.String(), `"name":"users.tokens"`) {
		t.Fatalf("read-scope tools/list = %d %s", listed.Code, listed.Body.String())
	}

	called := call(http.MethodPost, "/api/mcp", mcpProtocolVersion, "tools/call", "users.me", "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"users.me","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	var result struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(called.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode tools/call response: %v (%s)", err, called.Body.String())
	}
	if called.Code != http.StatusOK || result.Result.IsError || len(result.Result.Content) != 1 || !strings.Contains(result.Result.Content[0].Text, "mcp-user") {
		t.Fatalf("tools/call = %d %s", called.Code, called.Body.String())
	}
	if !dispatchObserved {
		t.Fatal("tools/call bypassed the configured API middleware chain")
	}

	badOrigin := call(http.MethodPost, "/mcp", mcpProtocolVersion, "tools/list", "", "https://evil.example", `{"jsonrpc":"2.0","id":5,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if badOrigin.Code != http.StatusForbidden {
		t.Fatalf("bad Origin response = %d %s", badOrigin.Code, badOrigin.Body.String())
	}

	for _, protocol := range []string{"", "2025-11-25"} {
		notification := call(http.MethodPost, "/mcp", protocol, "", "", "", `{"jsonrpc":"2.0","method":"notifications/cancelled"}`)
		if notification.Code != http.StatusBadRequest || !strings.Contains(notification.Body.String(), `"code":-32000`) || !strings.Contains(notification.Body.String(), "supported version: "+mcpProtocolVersion) {
			t.Fatalf("notification with protocol %q response = %d %s; want unsupported protocol version", protocol, notification.Code, notification.Body.String())
		}
	}
	currentNotification := call(http.MethodPost, "/mcp", mcpProtocolVersion, "", "", "", `{"jsonrpc":"2.0","method":"notifications/cancelled"}`)
	if currentNotification.Code != http.StatusBadRequest || !strings.Contains(currentNotification.Body.String(), `"code":-32600`) {
		t.Fatalf("current-version notification response = %d %s; want Invalid Request before header validation", currentNotification.Code, currentNotification.Body.String())
	}

	nullID := call(http.MethodPost, "/mcp", mcpProtocolVersion, "", "", "", `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`)
	if nullID.Code != http.StatusBadRequest || !strings.Contains(nullID.Body.String(), `"code":-32020`) {
		t.Fatalf("explicit null ID response = %d %s; null ID is present and must reach header validation", nullID.Code, nullID.Body.String())
	}

	get := call(http.MethodGet, "/mcp", "", "", "", "", "")
	if get.Code != http.StatusMethodNotAllowed || get.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET response = %d headers=%v body=%s", get.Code, get.Header(), get.Body.String())
	}
}

func TestMCPOriginDoesNotTrustRequestHostFromResolver(t *testing.T) {
	ts := newTestServer(t)
	h := ts.handler
	h.publicURLs = urlvars.New(urlvars.Options{
		Listen: "0.0.0.0", Port: 8080, Domain: "", Hostname: "node.example.test",
		SkipPublicIPDetection: true,
	})
	h.resolveOrigin = func(r *http.Request) (string, string) {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return scheme, scheme + "://" + r.Host
	}
	req := httptest.NewRequest(http.MethodPost, "http://attacker.example/mcp", nil)
	req.Host = "attacker.example"
	req.RemoteAddr = "203.0.113.9:51000"
	if h.mcpOriginAllowed(req, "http://attacker.example") {
		t.Fatal("MCP trusted an Origin that matched only the resolver's request Host")
	}
}

func TestMCPHelpPageNegotiatesTextAndJSON(t *testing.T) {
	ts := newTestServer(t)

	textRequest := httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
	textRequest.Header.Set("Accept", "text/plain")
	textResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(textResponse, textRequest)
	if textResponse.Code != http.StatusOK || textResponse.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("text MCP help response = %d %q", textResponse.Code, textResponse.Header().Get("Content-Type"))
	}
	if !strings.Contains(textResponse.Body.String(), "What this is") || !strings.Contains(textResponse.Body.String(), "DNS zone workflows") {
		t.Fatalf("text MCP help response omitted page content: %s", textResponse.Body.String())
	}

	jsonRequest := httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(jsonResponse, jsonRequest)
	if jsonResponse.Code != http.StatusOK || jsonResponse.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("JSON MCP help response = %d %q", jsonResponse.Code, jsonResponse.Header().Get("Content-Type"))
	}
	if !strings.Contains(jsonResponse.Body.String(), `"enabled": true`) || !strings.Contains(jsonResponse.Body.String(), `"project":`) {
		t.Fatalf("JSON MCP help response omitted required fields: %s", jsonResponse.Body.String())
	}
}

func TestMCPInputSchemaPreservesOpenAPINestedTypes(t *testing.T) {
	var input swagger.ObjectType
	for _, object := range apiTypes {
		if object.Name == "CreatedZone" {
			input = object
			break
		}
	}
	if input.Name == "" {
		t.Fatal("CreatedZone OpenAPI type is missing")
	}
	schema := (&Handler{}).mcpInputSchema(swagger.Operation{RequestType: input.Name})
	properties := schema["properties"].(map[string]any)
	zone := properties["zone"].(map[string]any)
	if zone["type"] != "object" || zone["additionalProperties"] != false {
		t.Fatalf("nested object schema = %#v", zone)
	}
	zoneProperties := zone["properties"].(map[string]any)
	if _, ok := zoneProperties["name"]; !ok {
		t.Fatalf("nested object properties omit OpenAPI fields: %#v", zoneProperties)
	}
	verification := properties["verification"].(map[string]any)
	if _, ok := verification["properties"].(map[string]any); !ok {
		t.Fatalf("second nested object has no properties: %#v", verification)
	}
}

func TestMCPAdminToolsUseSharedRegistryAndExistingAdminHandler(t *testing.T) {
	ts := newTestServer(t)
	registry := swagger.NewRegistry()
	if err := registry.RegisterType(swagger.ObjectType{Name: "MCPAdminInput", Fields: []swagger.Field{{Name: "label", Kind: swagger.KindString, Required: true}}}); err != nil {
		t.Fatalf("register type: %v", err)
	}
	if err := registry.RegisterType(swagger.ObjectType{Name: "MCPAdminOutput", Fields: []swagger.Field{{Name: "ok", Kind: swagger.KindBool}}}); err != nil {
		t.Fatalf("register response type: %v", err)
	}
	operation := swagger.Operation{
		ID: "admin.nodes.rename", Method: http.MethodPatch, Scope: swagger.ScopeAPI,
		Path: "/server/{admin_path}/nodes", Summary: "Rename a node", Description: "Updates a node label.",
		Tag: "admin", Auth: swagger.AuthBearer, Params: []swagger.Param{{Name: "admin_path", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
		RequestType: "MCPAdminInput", ResponseKind: swagger.KindObject, ResponseType: "MCPAdminOutput",
	}
	if err := registry.Register(operation); err != nil {
		t.Fatalf("register operation: %v", err)
	}
	secretOperation := operation
	secretOperation.ID = "admin.security.totp.verify"
	secretOperation.Path = "/server/{admin_path}/totp"
	if err := registry.Register(secretOperation); err != nil {
		t.Fatalf("register secret operation: %v", err)
	}
	adminPath := strings.TrimPrefix(ts.handler.config.AdminBasePath(), "/server/")
	var dispatched bool
	ts.handler.SetMCPOperationRegistry(registry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched = true
		if r.Method != http.MethodPatch || !strings.HasSuffix(r.URL.Path, "/server/"+adminPath+"/nodes") {
			t.Errorf("admin MCP dispatch request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer adm_example" || r.Header.Get("Cookie") != "" {
			t.Errorf("admin MCP dispatch headers = %v", r.Header)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	}), nil)
	identity := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}
	tools := ts.handler.mcpTools(identity)
	var found *mcpTool
	for i := range tools {
		if tools[i].Name == operation.ID {
			found = &tools[i]
		}
		if tools[i].Name == secretOperation.ID {
			t.Fatalf("secret-bearing MFA operation %q was exposed", tools[i].Name)
		}
	}
	if found == nil {
		t.Fatal("shared admin operation is absent from tools/list")
	}
	properties := found.InputSchema["properties"].(map[string]any)
	if properties["label"] == nil || properties["admin_path"] == nil {
		t.Fatalf("admin input schema omitted shared request fields: %#v", properties)
	}
	_, route := ts.handler.mcpRoute(identity, operation.ID)
	if route == nil {
		t.Fatal("shared admin operation is absent from tools/call")
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	_, status := ts.handler.callMCPTool(request, identity, "adm_example", route, map[string]json.RawMessage{
		"admin_path": json.RawMessage(`"` + adminPath + `"`), "label": json.RawMessage(`"node label"`),
	})
	if !dispatched || status != http.StatusOK {
		t.Fatalf("existing admin handler dispatch observed=%t status=%d", dispatched, status)
	}
}

func TestMCPHealthOperationUsesTheSharedDefinitionAndHandler(t *testing.T) {
	ts := newTestServer(t)
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry); err != nil {
		t.Fatalf("register fixed server operations: %v", err)
	}
	if err := registry.Validate(); err != nil {
		t.Fatalf("validate fixed server operations: %v", err)
	}
	observed := make(map[string]bool)
	serverAPIs := map[string]http.Handler{}
	serverAPIs["server.healthz"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed["server.healthz"] = true
		if r.Method != http.MethodGet || r.URL.Path != ts.handler.apiBase()+"/server/healthz" {
			t.Errorf("health MCP dispatch request = %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	})
	ts.handler.SetMCPOperationRegistry(registry, nil, serverAPIs)
	identity := middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "read"}
	_, route := ts.handler.mcpRoute(identity, "server.healthz")
	if route == nil {
		t.Fatal("fixed server health operation is absent from tools/list and tools/call")
	}
	_, status := ts.handler.callMCPTool(httptest.NewRequest(http.MethodPost, "/mcp", nil), identity, "usr_example", route, nil)
	if status != http.StatusOK || !observed["server.healthz"] {
		t.Fatalf("health MCP dispatch observed=%t status=%d", observed["server.healthz"], status)
	}
}

func TestMCPOperationVisibilityFollowsTokenScopeAndOwner(t *testing.T) {
	readWrite := swagger.Operation{ID: "zones.records.update", Method: http.MethodPatch, Scope: swagger.ScopeAPI, Path: "/orgs/{slug}/zones/{zone_id}", Auth: swagger.AuthBearer, Tag: "zones"}
	delete := readWrite
	delete.ID = "zones.records.delete"
	delete.Method = http.MethodDelete
	adminRead := swagger.Operation{ID: "server.settings.get", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/server/administration/settings", Auth: swagger.AuthBearer, Tag: "admin"}
	adminGlobalRead := swagger.Operation{ID: "admin.nodes.list", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/server/administration/nodes", Auth: swagger.AuthBearer, Tag: "admin", RequiredTokenScope: "global"}
	userRead := swagger.Operation{ID: "users.me", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/me", Auth: swagger.AuthBearer, Tag: "users"}
	orgRead := swagger.Operation{ID: "orgs.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/orgs/{slug}", Auth: swagger.AuthBearer, Tag: "orgs"}
	orgList := swagger.Operation{ID: "orgs.list", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/orgs", Auth: swagger.AuthBearer, Tag: "orgs"}
	ddnsUpdate := swagger.Operation{ID: "ddns.update", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/ddns/update", Auth: swagger.AuthBearer, Tag: "ddns"}
	publicRead := swagger.Operation{ID: "data.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/health", Auth: swagger.AuthNone, Tag: "data"}
	secret := swagger.Operation{ID: "users.tokens.list", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/tokens", Auth: swagger.AuthBearer, Tag: "users"}

	for _, test := range []struct {
		name string
		op   swagger.Operation
		info middleware.AuthInfo
		want bool
	}{
		{name: "read-write allows update", op: readWrite, info: middleware.AuthInfo{TokenScope: "read-write", TokenOwnerType: "user"}, want: true},
		{name: "read-write denies delete", op: delete, info: middleware.AuthInfo{TokenScope: "read-write", TokenOwnerType: "user"}},
		{name: "global user cannot see operator tools", op: adminRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}},
		{name: "operator sees operator tools", op: adminRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "admin"}, want: true},
		{name: "read admin token cannot see global-only read", op: adminGlobalRead, info: middleware.AuthInfo{TokenScope: "read", TokenOwnerType: "admin"}},
		{name: "global admin token sees global-only read", op: adminGlobalRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "admin"}, want: true},
		{name: "admin token cannot see user bearer operation", op: userRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "admin"}},
		{name: "admin token can use public operation", op: publicRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "admin"}, want: true},
		{name: "organization token cannot see user bearer operation", op: userRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "org"}},
		{name: "organization token can use its organization operation", op: orgRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "org"}, want: true},
		{name: "organization token cannot list organizations", op: orgList, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "org"}},
		{name: "user token can use organization operations", op: orgRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}, want: true},
		{name: "user token cannot use admin operation", op: adminRead, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}},
		{name: "DDNS credential can use its update operation", op: ddnsUpdate, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user", TokenCapability: "ddns:update:42", Scopes: []string{"records:write"}}, want: true},
		{name: "ordinary user token cannot use DDNS update operation", op: ddnsUpdate, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}},
		{name: "organization token can use public operation", op: publicRead, info: middleware.AuthInfo{TokenScope: "read", TokenOwnerType: "org"}, want: true},
		{name: "token issuance is never a tool", op: secret, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}},
		{name: "binary endpoints are never tools", op: swagger.Operation{ID: "server.agentBinary", Method: http.MethodGet, Scope: swagger.ScopeAPI, Auth: swagger.AuthBearer, Binary: "application/octet-stream"}, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}},
		{name: "activation secret is never a tool", op: swagger.Operation{ID: "admin.users.create", Method: http.MethodPost, Scope: swagger.ScopeAPI, Auth: swagger.AuthBearer, Tag: "admin"}, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "admin"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := mcpOperationAllowed(test.op, test.info); got != test.want {
				t.Fatalf("mcpOperationAllowed() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRESTTokenScopeRequiresDeclaredOperationScope(t *testing.T) {
	operation := swagger.Operation{
		ID: "admin.nodes.list", Method: http.MethodGet, Scope: swagger.ScopeAPI,
		Auth: swagger.AuthBearer, Tag: "admin", RequiredTokenScope: "global",
	}
	if tokenScopeAllows(operation, middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "read"}) {
		t.Fatal("read-scoped admin token can use a global-only REST operation")
	}
	if !tokenScopeAllows(operation, middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}) {
		t.Fatal("global-scoped admin token cannot use a global-only REST operation")
	}
}

func TestMCPTokenAdmissionMatchesSupportedTokenTypes(t *testing.T) {
	for _, test := range []struct {
		name string
		info middleware.AuthInfo
		want bool
	}{
		{name: "admin token", info: middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}, want: true},
		{name: "user token", info: middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "read"}, want: true},
		{name: "organization token", info: middleware.AuthInfo{TokenOwnerType: "org", TokenScope: "read"}, want: true},
		{name: "agent token", info: middleware.AuthInfo{TokenOwnerType: "org", TokenScope: "agent"}},
		{name: "unknown token owner", info: middleware.AuthInfo{TokenOwnerType: "service", TokenScope: "global"}},
		{name: "session", info: middleware.AuthInfo{SessionID: "session", TokenOwnerType: "user", TokenScope: "read"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := mcpTokenAllowed(test.info); got != test.want {
				t.Fatalf("mcpTokenAllowed() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestMCPUsesRESTTokenScopeForEveryEligibleOperation(t *testing.T) {
	profiles := []middleware.AuthInfo{
		{TokenScope: "read", TokenOwnerType: "user"},
		{TokenScope: "read-write", TokenOwnerType: "user"},
		{TokenScope: "global", TokenOwnerType: "user"},
	}
	for _, route := range apiRoutes() {
		if !mcpOperationEligible(route.op) {
			continue
		}
		for _, profile := range profiles {
			if !mcpOwnerRouteAllows(route.op, profile) {
				continue
			}
			if got, want := mcpOperationAllowed(route.op, profile), tokenScopeAllows(route.op, profile); got != want {
				t.Errorf("MCP scope for %s %s and %s/%s = %t, REST = %t", route.op.Method, route.op.Path, profile.TokenOwnerType, profile.TokenScope, got, want)
			}
		}
	}
}

func TestMCPRoutesCoverEveryEligibleSharedOperation(t *testing.T) {
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register fixed server operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register project API operations: %v", err)
	}
	if err := registry.Validate(); err != nil {
		t.Fatalf("validate shared operations: %v", err)
	}
	handler := &Handler{}
	handler.SetMCPOperationRegistry(registry, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), map[string]http.Handler{
		"server.healthz": http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	})

	routes := make(map[string]apiRoute)
	for _, route := range handler.mcpRoutes() {
		if _, exists := routes[route.op.ID]; exists {
			t.Errorf("MCP route %q is registered more than once", route.op.ID)
		}
		routes[route.op.ID] = route
	}
	for _, operation := range registry.Operations() {
		if !mcpOperationEligible(operation) {
			continue
		}
		if _, exists := routes[operation.ID]; !exists {
			t.Errorf("eligible shared API operation %q (%s %s) has no MCP tool route", operation.ID, operation.Method, operation.Path)
		}
	}
}

func TestMCPRegistryScopeParityAcrossTokenOwners(t *testing.T) {
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register fixed server operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register project API operations: %v", err)
	}
	if err := registry.Validate(); err != nil {
		t.Fatalf("validate shared operations: %v", err)
	}
	handler := &Handler{}
	handler.SetMCPOperationRegistry(registry, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), map[string]http.Handler{
		"server.healthz": http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	})

	profiles := []middleware.AuthInfo{
		{TokenOwnerType: "admin", TokenScope: "read"},
		{TokenOwnerType: "admin", TokenScope: "read-write"},
		{TokenOwnerType: "admin", TokenScope: "global"},
		{TokenOwnerType: "user", TokenScope: "read"},
		{TokenOwnerType: "user", TokenScope: "read-write"},
		{TokenOwnerType: "user", TokenScope: "global"},
		{TokenOwnerType: "org", TokenScope: "read"},
		{TokenOwnerType: "org", TokenScope: "read-write"},
		{TokenOwnerType: "org", TokenScope: "global"},
	}
	for _, route := range handler.mcpRoutes() {
		if !mcpOperationEligible(route.op) {
			continue
		}
		for _, profile := range profiles {
			if !mcpOwnerRouteAllows(route.op, profile) {
				continue
			}
			want := tokenScopeAllows(route.op, profile)
			if got := mcpOperationAllowed(route.op, profile); got != want {
				t.Errorf("MCP visibility for %s %s and %s/%s = %t, REST = %t", route.op.Method, route.op.Path, profile.TokenOwnerType, profile.TokenScope, got, want)
			}
		}
	}
}
