package admin

import (
	"context"
	"testing"
)

func TestAuditAPIUsesContextAwareCallback(t *testing.T) {
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "mcp")
	called := false
	h := &Handler{
		audit: func(string, string, map[string]any, bool) {
			t.Fatal("legacy audit callback called when context-aware callback exists")
		},
		auditContext: func(got context.Context, event, actor string, _ map[string]any, success bool) {
			called = true
			if got != ctx || event != "config.updated" || actor != "operator" || !success {
				t.Fatalf("audit callback got context=%v event=%q actor=%q success=%t", got, event, actor, success)
			}
		},
	}
	h.auditAPI(ctx, "config.updated", "operator", nil, true)
	if !called {
		t.Fatal("context-aware audit callback was not called")
	}
}

func TestAuditAPIFallsBackToLegacyCallback(t *testing.T) {
	called := false
	h := &Handler{audit: func(event, actor string, _ map[string]any, success bool) {
		called = event == "config.updated" && actor == "operator" && success
	}}
	h.auditAPI(context.Background(), "config.updated", "operator", nil, true)
	if !called {
		t.Fatal("legacy audit callback was not called")
	}
}
