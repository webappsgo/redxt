package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminBlocklistOperationsShareOpenAPIMCPContract(t *testing.T) {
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
		{"admin.blocklists.list", http.MethodGet, "/server/{admin_path}/network/blocklists", false},
		{"admin.blocklists.stats", http.MethodGet, "/server/{admin_path}/network/blocklists/stats", false},
		{"admin.blocklists.check", http.MethodGet, "/server/{admin_path}/network/blocklists/check/{ip}", false},
		{"admin.blocklists.patch", http.MethodPatch, "/server/{admin_path}/network/blocklists", true},
		{"admin.blocklists.sources.create", http.MethodPost, "/server/{admin_path}/network/blocklists/sources", true},
		{"admin.blocklists.sources.patch", http.MethodPatch, "/server/{admin_path}/network/blocklists/sources/{id}", true},
		{"admin.blocklists.sources.delete", http.MethodDelete, "/server/{admin_path}/network/blocklists/sources/{id}", true},
		{"admin.blocklists.update", http.MethodPost, "/server/{admin_path}/network/blocklists/update", true},
		{"admin.blocklists.update_source", http.MethodPost, "/server/{admin_path}/network/blocklists/update/{id}", true},
	}
	for _, test := range operations {
		op, ok := registry.Operation(test.id)
		if !ok || op.Method != test.method || op.Path != test.path {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q required scope = %q", test.id, op.RequiredTokenScope)
		}
		if mcpOperationAllowed(op, userGlobal) || !mcpOperationAllowed(op, adminGlobal) {
			t.Errorf("operation %q admin/user access mismatch", test.id)
		}
		if test.write == mcpOperationAllowed(op, adminRead) {
			t.Errorf("operation %q read-scope access mismatch", test.id)
		}
		if _, route := ts.handler.mcpRoute(adminGlobal, test.id); route == nil {
			t.Errorf("operation %q is registered but has no MCP dispatch route", test.id)
		}
	}
	create, _ := registry.Operation("admin.blocklists.sources.create")
	createSchema := ts.handler.mcpInputSchema(create)["properties"].(map[string]any)
	for _, key := range []string{"id", "type", "url", "format", "enabled"} {
		if _, ok := createSchema[key]; !ok {
			t.Errorf("source create MCP input omits %q", key)
		}
	}
	if _, hasName := createSchema["name"]; hasName {
		t.Error("source create MCP input exposes the obsolete name field")
	}
	remove, _ := registry.Operation("admin.blocklists.sources.delete")
	for _, tool := range ts.handler.mcpTools(adminGlobal) {
		if tool.Name == remove.ID && (tool.Annotations["destructiveHint"] != true || tool.Annotations["idempotentHint"] != true) {
			t.Fatalf("source delete MCP annotations = %#v", tool.Annotations)
		}
	}
	document, err := swagger.BuildDocument(swagger.Options{
		Registry: registry, Info: swagger.DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: "/api/v1",
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	deletePath := document.Paths["/api/v1/server/{admin_path}/network/blocklists/sources/{id}"].Delete
	if deletePath == nil || deletePath.Responses["204"].Content != nil {
		t.Fatalf("blocklist source DELETE OpenAPI response = %+v", deletePath)
	}
}
