package startup

import (
	"context"

	"github.com/webappsgo/redxt/src/server/middleware"
)

func auditSource(ctx context.Context) string {
	if identity, ok := middleware.AuthFromContext(ctx); ok && identity.Source == "mcp" {
		return "mcp"
	}
	return "api"
}
