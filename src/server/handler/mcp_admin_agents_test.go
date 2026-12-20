package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestMCPAdminAgentListUsesSharedDefinitionAndAdminAPI(t *testing.T) {
	ts := newTestServer(t)
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true); err != nil {
		t.Fatalf("register fixed server operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register API operations: %v", err)
	}
	if err := registry.Validate(); err != nil {
		t.Fatalf("validate API operations: %v", err)
	}
	adminPath := strings.TrimPrefix(ts.handler.config.AdminBasePath(), "/server/")
	dispatched := false
	ts.handler.SetMCPOperationRegistry(registry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched = true
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/server/"+adminPath+"/agents") {
			t.Errorf("admin agents MCP dispatch request = %s %s", r.Method, r.URL.Path)
		}
		identity, ok := middleware.AuthFromContext(r.Context())
		if !ok || identity.Source != "mcp" {
			t.Errorf("admin agents dispatch identity = %#v, present=%t", identity, ok)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agents":[]}}`))
	}), nil)

	adminRead := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "read"}
	adminGlobal := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}
	wantRead := map[string]bool{
		"admin.agents.list": true, "admin.agents.read": true, "admin.agents.metrics": true,
		"admin.agents.update": false, "admin.agents.delete": false,
		"admin.agents.token.create": false, "admin.agents.token.rotate": false,
		"admin.agents.register": false, "admin.agents.heartbeat": false,
		"admin.agents.report": false, "admin.agents.policy": false,
	}
	wantGlobal := map[string]bool{
		"admin.agents.list": true, "admin.agents.read": true, "admin.agents.metrics": true,
		"admin.agents.update": true, "admin.agents.delete": true,
		"admin.agents.token.create": false, "admin.agents.token.rotate": false,
		"admin.agents.register": false, "admin.agents.heartbeat": false,
		"admin.agents.report": false, "admin.agents.policy": false,
	}
	operations := make(map[string]swagger.Operation)
	for _, operation := range registry.Operations() {
		operations[operation.ID] = operation
	}
	for name, want := range wantRead {
		operation, ok := operations[name]
		if !ok {
			t.Errorf("shared API registry omits %q", name)
			continue
		}
		if got := mcpOperationAllowed(operation, adminRead); got != want {
			t.Errorf("read-scoped admin access to %q = %t, want %t", name, got, want)
		}
		if got := mcpOperationAllowed(operation, adminGlobal); got != wantGlobal[name] {
			t.Errorf("global admin access to %q = %t, want %t", name, got, wantGlobal[name])
		}
	}
	adminTools := ts.handler.mcpTools(adminRead)
	listed := false
	for _, tool := range adminTools {
		listed = listed || tool.Name == "admin.agents.list"
	}
	if !listed {
		t.Fatal("read-scoped admin tools/list omits admin agent listing")
	}
	if _, route := ts.handler.mcpRoute(adminRead, "admin.agents.list"); route == nil {
		t.Fatal("read-scoped admin token cannot call admin agent listing")
	}
	userRead := middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "read"}
	for _, tool := range ts.handler.mcpTools(userRead) {
		if tool.Name == "admin.agents.list" {
			t.Fatal("regular-user tools/list exposes admin agent listing")
		}
	}
	if _, route := ts.handler.mcpRoute(userRead, "admin.agents.list"); route != nil {
		t.Fatal("regular-user token can call admin agent listing")
	}

	_, route := ts.handler.mcpRoute(adminRead, "admin.agents.list")
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	_, status := ts.handler.callMCPTool(request, adminRead, "adm_example", route, map[string]json.RawMessage{
		"admin_path": json.RawMessage(`"` + adminPath + `"`),
	})
	if !dispatched || status != http.StatusOK {
		t.Fatalf("admin agent listing dispatch observed=%t status=%d", dispatched, status)
	}
}
