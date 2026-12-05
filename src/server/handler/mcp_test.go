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

	badOrigin := call(http.MethodPost, "/mcp", mcpProtocolVersion, "tools/list", "", "https://evil.example", `{"jsonrpc":"2.0","id":5,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	if badOrigin.Code != http.StatusForbidden {
		t.Fatalf("bad Origin response = %d %s", badOrigin.Code, badOrigin.Body.String())
	}
	get := call(http.MethodGet, "/mcp", "", "", "", "", "")
	if get.Code != http.StatusMethodNotAllowed || get.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET response = %d headers=%v body=%s", get.Code, get.Header(), get.Body.String())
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
	schema := mcpInputSchema(swagger.Operation{RequestType: input.Name})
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

func TestMCPOperationVisibilityFollowsTokenScopeAndOwner(t *testing.T) {
	readWrite := swagger.Operation{ID: "zones.records.update", Method: http.MethodPatch, Scope: swagger.ScopeAPI, Auth: swagger.AuthBearer, Tag: "zones"}
	delete := readWrite
	delete.ID = "zones.records.delete"
	delete.Method = http.MethodDelete
	adminRead := swagger.Operation{ID: "server.settings.get", Method: http.MethodGet, Scope: swagger.ScopeAPI, Auth: swagger.AuthBearer, Tag: "admin"}
	secret := swagger.Operation{ID: "users.tokens.list", Method: http.MethodGet, Scope: swagger.ScopeAPI, Auth: swagger.AuthBearer, Tag: "users"}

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
		{name: "token issuance is never a tool", op: secret, info: middleware.AuthInfo{TokenScope: "global", TokenOwnerType: "user"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := mcpOperationAllowed(test.op, test.info); got != test.want {
				t.Fatalf("mcpOperationAllowed() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestMCPUsesRESTTokenScopeForEveryEligibleOperation(t *testing.T) {
	profiles := []middleware.AuthInfo{
		{TokenScope: "read", TokenOwnerType: "user"},
		{TokenScope: "read-write", TokenOwnerType: "user"},
		{TokenScope: "global", TokenOwnerType: "user"},
		{TokenScope: "global", TokenOwnerType: "admin"},
	}
	for _, route := range apiRoutes() {
		if !mcpOperationEligible(route.op) {
			continue
		}
		for _, profile := range profiles {
			if got, want := mcpOperationAllowed(route.op, profile), tokenScopeAllows(route.op, profile); got != want {
				t.Errorf("MCP scope for %s %s and %s/%s = %t, REST = %t", route.op.Method, route.op.Path, profile.TokenOwnerType, profile.TokenScope, got, want)
			}
		}
	}
}
