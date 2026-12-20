package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminIPControlOperationsShareOpenAPIMCPContract(t *testing.T) {
	ts := newTestServer(t)
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register fixed server operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register API operations: %v", err)
	}
	if err := registry.Validate(); err != nil {
		t.Fatalf("validate API operations: %v", err)
	}
	ts.handler.SetMCPOperationRegistry(registry, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil)

	adminRead := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "read"}
	adminGlobal := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}
	userGlobal := middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "global"}
	operations := []struct {
		id     string
		method string
		path   string
		write  bool
	}{
		{"admin.security.blocked_ips.list", http.MethodGet, "/server/{admin_path}/security/blocked-ips", false},
		{"admin.security.blocked_ips.create", http.MethodPost, "/server/{admin_path}/security/blocked-ips", true},
		{"admin.security.blocked_ips.read", http.MethodGet, "/server/{admin_path}/security/blocked-ips/{ip}", false},
		{"admin.security.blocked_ips.update", http.MethodPatch, "/server/{admin_path}/security/blocked-ips/{ip}", true},
		{"admin.security.blocked_ips.delete", http.MethodDelete, "/server/{admin_path}/security/blocked-ips/{ip}", true},
		{"admin.security.blocked_ips.bulk", http.MethodPost, "/server/{admin_path}/security/blocked-ips/bulk", true},
		{"admin.security.blocked_ips.export", http.MethodGet, "/server/{admin_path}/security/blocked-ips/export", false},
		{"admin.security.blocked_ips.purge_expired", http.MethodDelete, "/server/{admin_path}/security/blocked-ips/expired", true},
		{"admin.security.allowlist.list", http.MethodGet, "/server/{admin_path}/security/allowlist", false},
		{"admin.security.allowlist.create", http.MethodPost, "/server/{admin_path}/security/allowlist", true},
		{"admin.security.allowlist.delete", http.MethodDelete, "/server/{admin_path}/security/allowlist/{id}", true},
		{"admin.security.allowlist.check", http.MethodGet, "/server/{admin_path}/security/allowlist/check/{ip}", false},
		{"admin.security.locked_accounts.list", http.MethodGet, "/server/{admin_path}/security/locked-accounts", false},
		{"admin.security.locked_accounts.unlock", http.MethodDelete, "/server/{admin_path}/security/locked-accounts/{kind}/{id}", true},
	}
	for _, test := range operations {
		op, ok := registry.Operation(test.id)
		if !ok || op.Method != test.method || op.Path != test.path {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q required scope = %q", test.id, op.RequiredTokenScope)
		}
		_, route := ts.handler.mcpRoute(adminGlobal, test.id)
		if test.id == "admin.security.blocked_ips.export" {
			if route != nil || mcpOperationEligible(op) {
				t.Error("binary attachment export was exposed as an MCP tool")
			}
			continue
		}
		if mcpOperationAllowed(op, userGlobal) || !mcpOperationAllowed(op, adminGlobal) {
			t.Errorf("operation %q admin/user visibility mismatch", test.id)
		}
		if test.write == mcpOperationAllowed(op, adminRead) {
			t.Errorf("operation %q read-scope visibility mismatch", test.id)
		}
		if route == nil {
			t.Errorf("operation %q is registered but has no MCP dispatch route", test.id)
		}
	}
	create, _ := registry.Operation("admin.security.blocked_ips.create")
	createProperties := ts.handler.mcpInputSchema(create)["properties"].(map[string]any)
	for _, field := range []string{"ip", "reason", "duration"} {
		if _, ok := createProperties[field]; !ok {
			t.Errorf("blocked-IP create input omits %q", field)
		}
	}
	bulk, _ := registry.Operation("admin.security.blocked_ips.bulk")
	bulkProperties := ts.handler.mcpInputSchema(bulk)["properties"].(map[string]any)
	if _, ok := bulkProperties["ips"]; !ok {
		t.Fatal("bulk unblock MCP input omits ips")
	}
	for _, id := range []string{"admin.security.blocked_ips.delete", "admin.security.allowlist.delete", "admin.security.locked_accounts.unlock"} {
		found := false
		for _, tool := range ts.handler.mcpTools(adminGlobal) {
			if tool.Name == id {
				found = true
				if tool.Annotations["destructiveHint"] != true || tool.Annotations["idempotentHint"] != true {
					t.Errorf("delete tool %q annotations = %#v", id, tool.Annotations)
				}
			}
		}
		if !found {
			t.Errorf("tools/list omits %q", id)
		}
	}
	document, err := swagger.BuildDocument(swagger.Options{
		Registry: registry, Info: swagger.DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: "/api/v1",
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	export := document.Paths["/api/v1/server/{admin_path}/security/blocked-ips/export"].Get
	if export == nil || export.Responses["200"].Content["text/csv"].Schema.Type != "string" {
		t.Fatalf("blocked-IP export OpenAPI response = %+v", export)
	}
}
