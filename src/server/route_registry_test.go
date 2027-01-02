package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/swagger"
)

func TestRouteRegistryOwnsMountsAndRechecksConditions(t *testing.T) {
	mux := http.NewServeMux()
	enabled := false
	registry := NewRouteRegistry(mux, func(condition string) bool {
		return condition == "enabled" && enabled
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	route := Route{Method: http.MethodGet, Kind: "page", Path: "/optional", MountedWhen: "enabled", Handler: handler}
	if err := registry.Add(route); err != nil {
		t.Fatalf("add route: %v", err)
	}
	if err := registry.Add(route); err == nil {
		t.Fatal("duplicate route registration succeeded")
	}

	request := httptest.NewRequest(http.MethodGet, "/optional", nil)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled route status = %d, want %d", response.Code, http.StatusNotFound)
	}
	enabled = true
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("enabled route status = %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestRouteRegistryRejectsClassAndKindContradictions(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	cases := []Route{
		{Method: http.MethodGet, Kind: "other", Path: "/invalid-kind", Handler: handler},
		{Method: http.MethodGet, Kind: "internal", Path: "/internal", Handler: handler},
		{Method: http.MethodGet, Kind: "page", Path: "/invalid-class", Class: "forever", Handler: handler},
	}
	for _, route := range cases {
		if err := registry.Add(route); err == nil {
			t.Errorf("invalid route %+v was accepted", route)
		}
	}
	if got := routeKindForPath("/api/v1/server/metrics"); got != "internal" {
		t.Fatalf("versioned metrics route kind = %q, want internal", got)
	}
	if got := routeKindForPath("/users/notifications/ws"); got != "internal" {
		t.Fatalf("notification stream route kind = %q, want internal", got)
	}
}

func TestPageRegistryComposesHubPagesAndExcludesActionRoutes(t *testing.T) {
	registry := NewTypedRouteRegistry(http.NewServeMux(), nil, "page")
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	entries := []struct {
		pattern string
		handler http.Handler
	}{
		{"GET /server/help/mcp", WithPageMetadata(PageMetadata{
			Path: "/server/help/mcp", Hub: "help", TitleKey: "help.mcp", Order: 1,
		}, handler)},
		{"GET /server/preferences/sync", WithPageMetadata(PageMetadata{
			Path: "/server/preferences/sync", Hub: "preferences", TitleKey: "preferences.sync", Order: 1,
		}, handler)},
		{"GET /server/preferences/sync/import", handler},
		{"POST /server/preferences/sync", handler},
		{"GET /manifest.json", handler},
		{"GET /static/", handler},
		{"GET /.well-known/pgp-key.asc", handler},
	}
	for _, entry := range entries {
		registry.Handle(entry.pattern, entry.handler)
	}
	all := registry.PageRegistry().Entries()
	if len(all) != 2 {
		t.Fatalf("global page registry has %d entries, want 2: %+v", len(all), all)
	}
	help := registry.PageRegistry().Child("help").Entries()
	if len(help) != 1 || help[0].Path != "/server/help/mcp" {
		t.Fatalf("help child registry = %+v", help)
	}
	preferences := registry.PageRegistry().Child("preferences").Entries()
	if len(preferences) != 1 || preferences[0].Path != "/server/preferences/sync" {
		t.Fatalf("preferences child registry = %+v", preferences)
	}
}

func TestPageRegistrySitemapEntriesFollowLiveRouteConditions(t *testing.T) {
	enabled := false
	registry := NewRouteRegistry(http.NewServeMux(), func(condition string) bool {
		return condition == "public-page.enabled" && enabled
	})
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	metadata := PageMetadata{Path: "/server/optional", Sitemap: true}
	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: "page", Path: "/server/optional",
		MountedWhen: "public-page.enabled", Page: &metadata, Handler: handler,
	}); err != nil {
		t.Fatalf("add conditional page: %v", err)
	}
	if got := registry.PageRegistry().SitemapPaths(); len(got) != 0 {
		t.Fatalf("disabled sitemap paths = %v, want none", got)
	}
	enabled = true
	if got := registry.PageRegistry().SitemapPaths(); len(got) != 1 || got[0] != "/server/optional" {
		t.Fatalf("enabled sitemap paths = %v, want /server/optional", got)
	}
}

func TestRouteRegistryDeclaresOperationBeforeMountAndPreservesDefinition(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	operation := swagger.Operation{
		ID: "server.health", Method: http.MethodGet, Scope: swagger.ScopeAPI,
		Path: "/server/healthz", Summary: "Health status",
	}
	if err := registry.DeclareOperation(operation, "/api/v1", "administration"); err != nil {
		t.Fatalf("declare operation: %v", err)
	}
	operation.Scope = swagger.ScopeRoot
	operation.Path = "/api/v1/server/healthz"
	if err := registry.Add(Route{
		Method: http.MethodGet, Kind: "api", Path: "/api/v1/server/healthz",
		Operation: &operation, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	}); err != nil {
		t.Fatalf("mount operation: %v", err)
	}
	got := registry.Operations()
	if len(got) != 1 || got[0].Scope != swagger.ScopeAPI || got[0].Path != "/server/healthz" {
		t.Fatalf("route inventory operation = %+v", got)
	}
}

func TestRouteRegistryDrivesPublicOperationDiscovery(t *testing.T) {
	enabled := false
	registry := NewRouteRegistry(http.NewServeMux(), func(condition string) bool {
		return condition == "feature.enabled" && enabled
	})
	for _, operation := range []swagger.Operation{
		{ID: "public.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/public", Summary: "Public read"},
		{ID: "feature.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/feature", Summary: "Feature read", MountedWhen: "feature.enabled"},
		{ID: "admin.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/server/{admin_path}/config", Tag: "admin"},
	} {
		if err := registry.DeclareOperation(operation, "/api/v1", "administration"); err != nil {
			t.Fatalf("declare %s: %v", operation.ID, err)
		}
	}
	if got := registry.ListedOperations(); len(got) != 1 || got[0].ID != "public.read" {
		t.Fatalf("initial listed operations = %+v, want only public.read", got)
	}
	if registry.IsListed("admin.read") || !registry.IsListed("public.read") {
		t.Fatal("route visibility lookup disagrees with declarations")
	}
	enabled = true
	got := registry.ListedOperations()
	if len(got) != 2 || got[0].ID != "feature.read" || got[1].ID != "public.read" {
		t.Fatalf("enabled listed operations = %+v, want feature.read and public.read", got)
	}
}

func TestRouteRegistryRemountsDeclaredOperationOnFork(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	operation := swagger.Operation{
		ID: "admin.assets.delete", Method: http.MethodDelete,
		Scope: swagger.ScopeRoot, Path: "/api/v1/server/administration/assets/{asset_id}",
	}
	mainHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if err := registry.Add(Route{
		Method: operation.Method, Kind: "api", Path: operation.Path,
		Operation: &operation, Handler: mainHandler,
	}); err != nil {
		t.Fatalf("add original operation: %v", err)
	}
	fork := registry.Fork(http.NewServeMux(), nil, "api")
	forkHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	if err := fork.Add(Route{
		Method: operation.Method, Kind: "api", Path: operation.Path,
		Operation: &operation, Handler: forkHandler,
	}); err != nil {
		t.Fatalf("remount declared operation on fork: %v", err)
	}
	response := httptest.NewRecorder()
	fork.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, operation.Path, nil))
	if response.Code != http.StatusAccepted {
		t.Fatalf("fork handler status = %d, want 202", response.Code)
	}
	if len(registry.Routes()) != 1 {
		t.Fatalf("fork remount created %d declarations, want 1", len(registry.Routes()))
	}
}

func TestRouteRegistryAllowsDifferentRootFallbacksOnForks(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	internal := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if err := registry.Add(Route{Kind: "internal", Internal: true, Path: "/", Handler: internal}); err != nil {
		t.Fatalf("add internal API fallback: %v", err)
	}
	fork := registry.Fork(http.NewServeMux(), nil, "api")
	apiFallback := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if err := fork.Add(Route{Kind: "api", Path: "/", Handler: apiFallback}); err != nil {
		t.Fatalf("add admin API fallback on fork: %v", err)
	}
	if len(registry.Routes()) != 1 {
		t.Fatalf("root fallback remount created %d inventory entries, want 1", len(registry.Routes()))
	}
}

func TestRouteRegistryMountsOneDeclarationOnMultipleHostMuxes(t *testing.T) {
	registry := NewRouteRegistry(http.NewServeMux(), nil)
	mainHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if err := registry.Add(Route{Method: http.MethodPost, Kind: "api", Path: "/update", Handler: mainHandler}); err != nil {
		t.Fatalf("declare main route: %v", err)
	}
	custom := registry.Fork(http.NewServeMux(), nil, "api")
	customHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	if err := custom.Mount("POST /update", customHandler); err != nil {
		t.Fatalf("mount shared route on custom-domain mux: %v", err)
	}
	mainResponse := httptest.NewRecorder()
	registry.ServeHTTP(mainResponse, httptest.NewRequest(http.MethodPost, "/update", nil))
	if mainResponse.Code != http.StatusNoContent {
		t.Fatalf("main mux status = %d, want 204", mainResponse.Code)
	}
	customResponse := httptest.NewRecorder()
	custom.ServeHTTP(customResponse, httptest.NewRequest(http.MethodPost, "/update", nil))
	if customResponse.Code != http.StatusAccepted {
		t.Fatalf("custom-domain mux status = %d, want 202", customResponse.Code)
	}
	if len(registry.Routes()) != 1 {
		t.Fatalf("multiple mounts created %d route declarations, want 1", len(registry.Routes()))
	}
}
