package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminSecurityPolicyOperationsShareOpenAPIMCPContract(t *testing.T) {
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
		id     string
		method string
		write  bool
	}{
		{id: "admin.security.policy.get", method: http.MethodGet},
		{id: "admin.security.policy.put", method: http.MethodPut, write: true},
		{id: "admin.security.policy.delete", method: http.MethodDelete, write: true},
	} {
		op, ok := registry.Operation(test.id)
		if !ok || op.Method != test.method || op.Path != "/server/{admin_path}/security/policy" {
			t.Fatalf("operation %q = %+v, present = %t", test.id, op, ok)
		}
		if !mcpOperationAllowed(op, adminGlobal) || mcpOperationAllowed(op, userGlobal) {
			t.Errorf("operation %q global admin/user MCP access mismatch", test.id)
		}
		if test.write != (op.RequiredTokenScope == "global") {
			t.Errorf("operation %q required scope = %q", test.id, op.RequiredTokenScope)
		}
		if test.write && mcpOperationAllowed(op, adminRead) {
			t.Errorf("read-scoped admin can access policy write operation %q", test.id)
		}
		if !test.write && !mcpOperationAllowed(op, adminRead) {
			t.Error("read-scoped admin cannot read the disclosure policy")
		}
	}
	put, _ := registry.Operation("admin.security.policy.put")
	input := ts.handler.mcpInputSchema(put)["properties"].(map[string]any)
	policy := input["policy"].(map[string]any)
	if policy["type"] != "string" {
		t.Fatalf("policy MCP input schema = %#v", policy)
	}
	reset, _ := registry.Operation("admin.security.policy.delete")
	for _, tool := range ts.handler.mcpTools(adminGlobal) {
		if tool.Name == reset.ID {
			if tool.Annotations["destructiveHint"] != true || tool.Annotations["idempotentHint"] != true {
				t.Fatalf("policy reset annotations = %#v", tool.Annotations)
			}
			return
		}
	}
	t.Fatal("admin tools/list omits the disclosure policy reset operation")
}
