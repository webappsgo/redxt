package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminUpdateOperationsShareOpenAPIMCPContract(t *testing.T) {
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

	operations := map[string]struct {
		method string
		path   string
	}{
		"admin.updates.get":   {http.MethodGet, "/server/{admin_path}/updates"},
		"admin.updates.patch": {http.MethodPatch, "/server/{admin_path}/updates"},
		"admin.updates.check": {http.MethodPost, "/server/{admin_path}/updates/check"},
		"admin.updates.apply": {http.MethodPost, "/server/{admin_path}/updates/apply"},
	}
	adminRead := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "read"}
	adminGlobal := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}
	userGlobal := middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "global"}
	for id, want := range operations {
		op, ok := registry.Operation(id)
		if !ok || op.Method != want.method || op.Path != want.path || op.RequiredTokenScope != "global" && id != "admin.updates.get" {
			t.Errorf("operation %q = %+v, present = %t", id, op, ok)
			continue
		}
		if !mcpOperationAllowed(op, adminGlobal) || mcpOperationAllowed(op, userGlobal) {
			t.Errorf("operation %q global admin/user MCP visibility does not match the admin route", id)
		}
		if id == "admin.updates.get" {
			if !mcpOperationAllowed(op, adminRead) {
				t.Error("read-scoped admin cannot read update settings")
			}
		} else if mcpOperationAllowed(op, adminRead) {
			t.Errorf("read-scoped admin can access update write operation %q", id)
		}
	}
	patch, _ := registry.Operation("admin.updates.patch")
	input := ts.handler.mcpInputSchema(patch)["properties"].(map[string]any)
	updateInput := input["update"].(map[string]any)["properties"].(map[string]any)
	for _, field := range []string{"branch", "auto_install", "defer_days", "cli_min_version", "agent_min_version"} {
		if _, ok := updateInput[field]; !ok {
			t.Errorf("update PATCH MCP input omits %q", field)
		}
	}
	apply, _ := registry.Operation("admin.updates.apply")
	if apply.ResponseType != "AdminUpdateApplyResult" || len(apply.ErrorStatuses) == 0 {
		t.Fatalf("update apply operation does not document its result and conflict status: %+v", apply)
	}
	document, err := swagger.BuildDocument(swagger.Options{
		Registry: registry, Info: swagger.DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: "/api/v1",
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	applyPath := document.Paths["/api/v1/server/{admin_path}/updates/apply"].Post
	if applyPath == nil || applyPath.Responses["409"].Content["application/json"].Schema.Ref == "" {
		t.Fatalf("update apply OpenAPI conflict response = %+v", applyPath)
	}
}
