package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminBackupOperationsShareOpenAPIMCPContract(t *testing.T) {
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
		{"admin.backups.list", http.MethodGet, "/server/{admin_path}/backup", false},
		{"admin.backups.create", http.MethodPost, "/server/{admin_path}/backup", true},
		{"admin.backups.read", http.MethodGet, "/server/{admin_path}/backup/{id}", false},
		{"admin.backups.delete", http.MethodDelete, "/server/{admin_path}/backup/{id}", true},
		{"admin.backups.download", http.MethodGet, "/server/{admin_path}/backup/{id}/download", false},
		{"admin.backups.restore", http.MethodPost, "/server/{admin_path}/backup/restore", true},
		{"admin.backups.test", http.MethodPost, "/server/{admin_path}/backup/test", true},
		{"admin.backups.settings.get", http.MethodGet, "/server/{admin_path}/backup/settings", false},
		{"admin.backups.settings.patch", http.MethodPatch, "/server/{admin_path}/backup/settings", true},
	}
	for _, test := range operations {
		op, ok := registry.Operation(test.id)
		if !ok || op.Method != test.method || op.Path != test.path {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q required scope = %q", test.id, op.RequiredTokenScope)
		}
		if test.id == "admin.backups.download" {
			if op.Binary != "application/octet-stream" || mcpOperationEligible(op) {
				t.Error("backup attachment download is not correctly marked as binary and MCP-ineligible")
			}
			if _, route := ts.handler.mcpRoute(adminGlobal, test.id); route != nil {
				t.Error("binary backup download was exposed as an MCP tool")
			}
			continue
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
	restore, _ := registry.Operation("admin.backups.restore")
	restoreFields := ts.handler.mcpInputSchema(restore)["properties"].(map[string]any)
	for _, field := range []string{"backup_file", "password", "scheduled_backup_password", "confirm"} {
		if _, ok := restoreFields[field]; !ok {
			t.Errorf("restore input schema omits %q", field)
		}
	}
	create, _ := registry.Operation("admin.backups.create")
	createFields := ts.handler.mcpInputSchema(create)["properties"].(map[string]any)
	if _, ok := createFields["password"]; !ok {
		t.Fatal("backup creation input omits optional archive password")
	}
	settings, _ := registry.Operation("admin.backups.settings.patch")
	settingsFields := ts.handler.mcpInputSchema(settings)["properties"].(map[string]any)
	if _, ok := settingsFields["backup"]; !ok {
		t.Fatal("backup settings input omits backup policy")
	}
	if _, ok := settingsFields["import"]; ok {
		t.Fatal("backup settings input exposes undeclared archive import limits")
	}
	document, err := swagger.BuildDocument(swagger.Options{
		Registry: registry, Info: swagger.DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: "/api/v1",
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	download := document.Paths["/api/v1/server/{admin_path}/backup/{id}/download"].Get
	if download == nil || download.Responses["200"].Content["application/octet-stream"].Schema.Type != "string" {
		t.Fatalf("backup download OpenAPI response = %+v", download)
	}
	if _, ok := document.Paths["/api/v1/server/{admin_path}/backup/restore"].Post.Responses["202"]; !ok {
		t.Fatal("backup restore OpenAPI document omits its 202 accepted response")
	}
}
