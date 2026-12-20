package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminPageOperationsShareOpenAPIMCPContract(t *testing.T) {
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
		{"admin.pages.list", http.MethodGet, "/server/{admin_path}/pages", false},
		{"admin.pages.about.get", http.MethodGet, "/server/{admin_path}/pages/about", false},
		{"admin.pages.about.patch", http.MethodPatch, "/server/{admin_path}/pages/about", true},
		{"admin.pages.privacy.get", http.MethodGet, "/server/{admin_path}/pages/privacy", false},
		{"admin.pages.privacy.patch", http.MethodPatch, "/server/{admin_path}/pages/privacy", true},
		{"admin.pages.contact.get", http.MethodGet, "/server/{admin_path}/pages/contact", false},
		{"admin.pages.contact.patch", http.MethodPatch, "/server/{admin_path}/pages/contact", true},
		{"admin.pages.help.get", http.MethodGet, "/server/{admin_path}/pages/help", false},
		{"admin.pages.help.patch", http.MethodPatch, "/server/{admin_path}/pages/help", true},
		{"admin.pages.terms.get", http.MethodGet, "/server/{admin_path}/pages/terms", false},
		{"admin.pages.terms.patch", http.MethodPatch, "/server/{admin_path}/pages/terms", true},
		{"admin.pages.reset", http.MethodDelete, "/server/{admin_path}/pages/{page}", true},
		{"admin.pages.preview", http.MethodPost, "/server/{admin_path}/pages/{page}/preview", true},
	}
	for _, test := range operations {
		op, ok := registry.Operation(test.id)
		if !ok || op.Method != test.method || op.Path != test.path {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q required scope = %q", test.id, op.RequiredTokenScope)
		}
		if !mcpOperationAllowed(op, adminGlobal) || mcpOperationAllowed(op, userGlobal) {
			t.Errorf("operation %q admin/user visibility mismatch", test.id)
		}
		if test.write == mcpOperationAllowed(op, adminRead) {
			t.Errorf("operation %q read-scope visibility mismatch", test.id)
		}
		if _, route := ts.handler.mcpRoute(adminGlobal, test.id); route == nil {
			t.Errorf("operation %q is registered but has no MCP dispatch route", test.id)
		}
	}
	contactPatch, _ := registry.Operation("admin.pages.contact.patch")
	contactFields := ts.handler.mcpInputSchema(contactPatch)["properties"].(map[string]any)
	for _, field := range []string{"enabled", "recipient_email", "captcha", "success_message"} {
		if _, ok := contactFields[field]; !ok {
			t.Errorf("contact patch input omits %q", field)
		}
	}
	if _, ok := contactFields["captcha_secret_key"]; ok {
		t.Fatal("contact patch input exposes a CAPTCHA secret")
	}
	for _, id := range []string{"admin.pages.about.patch", "admin.pages.contact.patch", "admin.pages.help.patch", "admin.pages.reset", "admin.pages.preview"} {
		op, _ := registry.Operation(id)
		_, route := ts.handler.mcpRoute(adminGlobal, id)
		if route == nil || !mcpOperationEligible(op) {
			t.Errorf("operation %q is not available as an MCP tool", id)
		}
	}
	for _, id := range []string{"admin.pages.reset", "admin.pages.preview"} {
		for _, tool := range ts.handler.mcpTools(adminGlobal) {
			if tool.Name == id && tool.Annotations["readOnlyHint"] == true {
				t.Errorf("mutating or administrative operation %q is marked read-only", id)
			}
		}
	}
	if _, ok := registry.Operation("admin.pages.preview"); !ok {
		t.Fatal("page preview operation is missing")
	}
	document, err := swagger.BuildDocument(swagger.Options{
		Registry: registry, Info: swagger.DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: "/api/v1",
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	if document.Paths["/api/v1/server/{admin_path}/pages/help"].Get == nil || document.Paths["/api/v1/server/{admin_path}/pages/help"].Patch == nil {
		t.Fatal("OpenAPI document omits the help GET or PATCH operation")
	}
}
