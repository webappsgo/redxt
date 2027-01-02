package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestAdminAPIRoutesMatchSwaggerRegistry(t *testing.T) {
	cfg := config.DefaultConfig()
	handler := &Handler{config: cfg}
	base := cfg.APIBasePath() + cfg.AdminBasePath()
	api := handler.apiForBase(nil, base, "")

	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register server API operations: %v", err)
	}

	for _, operation := range registry.Operations() {
		if !strings.Contains(operation.Path, "/{admin_path}/") {
			continue
		}
		if strings.HasPrefix(operation.ID, "admin.users.") || strings.HasPrefix(operation.ID, "admin.domains.") {
			continue
		}
		path := strings.ReplaceAll(operation.FullPath(cfg.APIBasePath()), "{admin_path}", strings.TrimPrefix(cfg.AdminBasePath(), "/server"))
		for _, parameter := range operation.Params {
			if parameter.In == swagger.ParamPath {
				path = strings.ReplaceAll(path, "{"+parameter.Name+"}", "test-value")
			}
		}
		request := httptest.NewRequest(operation.Method, path, nil)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound {
			t.Errorf("registered admin API operation %s %s is not mounted", operation.Method, path)
		}
	}
}

func TestAdminRoutePatternMatchesRequireTheSameParameterShape(t *testing.T) {
	if !adminRoutePatternMatches("/api/v1/server/administration/boot-assets/{asset_id}", "/api/v1/server/administration/boot-assets/{asset_id}") {
		t.Fatal("matching parameterized admin route did not match its operation")
	}
	if adminRoutePatternMatches("/api/v1/server/administration/boot-assets/import", "/api/v1/server/administration/boot-assets/{asset_id}") {
		t.Fatal("static import route matched a parameterized asset operation")
	}
	if adminRoutePatternMatches("/", "/api/v1/server/administration/agents/heartbeat") {
		t.Fatal("root catch-all matched a documented API operation")
	}
}
