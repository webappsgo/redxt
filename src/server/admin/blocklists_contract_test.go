package admin

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestBlocklistWriteRequiresGlobalScopeAndPreservesAuditContext(t *testing.T) {
	for _, test := range []struct {
		name    string
		auth    apiTokenAuth
		allowed bool
	}{
		{name: "operator", auth: apiTokenAuth{operator: true, scope: "global"}, allowed: true},
		{name: "global admin", auth: apiTokenAuth{scope: "global"}, allowed: true},
		{name: "read-write admin", auth: apiTokenAuth{scope: "read-write"}},
		{name: "read admin", auth: apiTokenAuth{scope: "read"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			got := (&Handler{}).blocklistWriteAllowed(response, test.auth)
			if got != test.allowed {
				t.Fatalf("blocklist write allowed = %t, want %t", got, test.allowed)
			}
		})
	}

	type contextKey struct{}
	wantContext := context.WithValue(context.Background(), contextKey{}, "mcp")
	called := false
	h := &Handler{auditContext: func(got context.Context, event, actor string, _ map[string]any, success bool) {
		called = true
		if got != wantContext || event != "blocklist.source_added" || actor != "operator" || !success {
			t.Fatalf("audit callback context=%v event=%q actor=%q success=%t", got, event, actor, success)
		}
	}}
	h.auditBlocklist(wantContext, "blocklist.source_added", apiTokenAuth{operator: true}, map[string]any{"id": "test"})
	if !called {
		t.Fatal("context-aware audit callback was not called")
	}
}
