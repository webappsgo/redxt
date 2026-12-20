package startup

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestAuditSourceFollowsAuthenticatedTransport(t *testing.T) {
	if got := auditSource(context.Background()); got != "api" {
		t.Fatalf("auditSource without transport = %q, want api", got)
	}
	request := middleware.WithAuthInfo(httptest.NewRequest("GET", "/", nil), middleware.AuthInfo{Source: "mcp"})
	if got := auditSource(request.Context()); got != "mcp" {
		t.Fatalf("auditSource for MCP transport = %q, want mcp", got)
	}
	request = middleware.WithAuthInfo(httptest.NewRequest("GET", "/", nil), middleware.AuthInfo{Source: "Authorization Bearer"})
	if got := auditSource(request.Context()); got != "api" {
		t.Fatalf("auditSource for REST transport = %q, want api", got)
	}
}
