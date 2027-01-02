package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminSecuritySettingsShareOpenAPIMCPContract(t *testing.T) {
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
	for _, test := range []struct {
		id    string
		write bool
	}{{id: "admin.security.settings.get"}, {id: "admin.security.settings.patch", write: true}} {
		op, ok := registry.Operation(test.id)
		if !ok || op.Path != "/server/{admin_path}/security/settings" {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if test.write != (op.Method == http.MethodPatch) || test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q method/scope mismatch: %+v", test.id, op)
		}
		if !mcpOperationAllowed(op, adminGlobal) || mcpOperationAllowed(op, userGlobal) {
			t.Errorf("operation %q global admin/user MCP access mismatch", test.id)
		}
		if test.write == mcpOperationAllowed(op, adminRead) {
			t.Errorf("operation %q read-scoped admin visibility mismatch", test.id)
		}
	}
	patch, _ := registry.Operation("admin.security.settings.patch")
	input := ts.handler.mcpInputSchema(patch)["properties"].(map[string]any)
	limit := input["limit"].(map[string]any)["properties"].(map[string]any)
	for _, key := range []string{"rate", "timeout"} {
		if _, ok := limit[key]; !ok {
			t.Errorf("security settings MCP input omits limit.%s", key)
		}
	}
	rate := limit["rate"].(map[string]any)["properties"].(map[string]any)
	for _, key := range []string{"read", "write", "health", "token_ops", "auth_failures", "upload", "per_client_max"} {
		if _, ok := rate[key]; !ok {
			t.Errorf("security settings MCP input omits limit.rate.%s", key)
		}
	}
	authFailures := rate["auth_failures"].(map[string]any)["properties"].(map[string]any)
	if _, ok := authFailures["per_ip"]; !ok {
		t.Error("security settings MCP input omits limit.rate.auth_failures.per_ip")
	}
	security := input["security"].(map[string]any)["properties"].(map[string]any)
	if _, ok := security["reports"]; !ok {
		t.Error("security settings MCP input omits security.reports")
	}
	timeout := limit["timeout"].(map[string]any)["properties"].(map[string]any)
	for _, key := range []string{"read", "write"} {
		if _, ok := timeout[key]; !ok {
			t.Errorf("security settings MCP input omits limit.timeout.%s", key)
		}
	}
}

func TestAdminBrowserReportSettingsShareOpenAPIMCPContract(t *testing.T) {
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

	for _, test := range []struct {
		id    string
		write bool
	}{{id: "admin.security.report_settings.get"}, {id: "admin.security.report_settings.patch", write: true}} {
		op, ok := registry.Operation(test.id)
		if !ok || op.Path != "/server/{admin_path}/security/report-settings" {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if test.write != (op.Method == http.MethodPatch) || test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q method/scope mismatch: %+v", test.id, op)
		}
	}

	patch, _ := registry.Operation("admin.security.report_settings.patch")
	input := ts.handler.mcpInputSchema(patch)["properties"].(map[string]any)
	web := input["web"].(map[string]any)["properties"].(map[string]any)
	for _, key := range []string{"reports", "csp", "headers"} {
		if _, ok := web[key]; !ok {
			t.Errorf("browser report settings MCP input omits web.%s", key)
		}
	}
	for _, route := range ts.handler.mcpRoutes() {
		if route.op.ID == "admin.security.report_settings.get" || route.op.ID == "admin.security.report_settings.patch" {
			if route.direct == nil {
				t.Errorf("MCP route %q has no API target", route.op.ID)
			}
		}
	}
}
