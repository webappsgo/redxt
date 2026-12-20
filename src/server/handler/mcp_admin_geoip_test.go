package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func TestMCPAdminGeoIPReadUsesSharedDefinitionAndAdminAPI(t *testing.T) {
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
	adminPath := strings.TrimPrefix(ts.handler.config.AdminBasePath(), "/server/")
	dispatched := false
	ts.handler.SetMCPOperationRegistry(registry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched = true
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/server/"+adminPath+"/network/geoip") {
			t.Errorf("GeoIP MCP dispatch request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer adm_example" || r.Header.Get("Cookie") != "" {
			t.Errorf("GeoIP MCP dispatch headers = %v", r.Header)
		}
		identity, ok := middleware.AuthFromContext(r.Context())
		if !ok || identity.Source != "mcp" {
			t.Errorf("GeoIP MCP dispatch identity = %#v, present=%t", identity, ok)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"deny_countries":[],"allow_countries":[],"unknown_behavior":"allow","tor_behavior":"allow","content_restrictions":{},"presets":{},"databases":[]}}`))
	}), nil)
	ts.handler.SetMCPDispatchMiddleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = middleware.WithAuthInfo(r, middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "read", Source: "mcp"})
			next.ServeHTTP(w, r)
		})
	})

	operation, ok := registry.Operation("admin.network.geoip.get")
	if !ok {
		t.Fatal("shared registry omits the GeoIP read operation")
	}
	patchOperation, ok := registry.Operation("admin.network.geoip.patch")
	if !ok || patchOperation.Method != http.MethodPatch || patchOperation.RequiredTokenScope != "global" {
		t.Fatalf("GeoIP patch operation = %+v, present = %t", patchOperation, ok)
	}
	updateOperation, ok := registry.Operation("admin.network.geoip.update")
	if !ok || updateOperation.Method != http.MethodPost || updateOperation.SuccessStatus != http.StatusAccepted || !updateOperation.ResponseBodyless {
		t.Fatalf("GeoIP update operation = %+v, present = %t", updateOperation, ok)
	}
	announcementsGet, ok := registry.Operation("admin.announcements.get")
	if !ok || announcementsGet.Method != http.MethodGet {
		t.Fatalf("announcements GET operation = %+v, present = %t", announcementsGet, ok)
	}
	announcementsPatch, ok := registry.Operation("admin.announcements.patch")
	if !ok || announcementsPatch.Method != http.MethodPatch || announcementsPatch.RequiredTokenScope != "global" {
		t.Fatalf("announcements PATCH operation = %+v, present = %t", announcementsPatch, ok)
	}
	adminRead := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "read"}
	adminGlobal := middleware.AuthInfo{TokenOwnerType: "admin", TokenScope: "global"}
	userRead := middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "read"}
	if !mcpOperationAllowed(operation, adminRead) || !mcpOperationAllowed(operation, adminGlobal) {
		t.Fatal("admin read/global token cannot access the GeoIP read operation")
	}
	if mcpOperationAllowed(operation, userRead) {
		t.Fatal("regular-user token can access the operator GeoIP read operation")
	}
	for _, restricted := range []swagger.Operation{patchOperation, updateOperation, announcementsPatch} {
		if !mcpOperationAllowed(restricted, adminGlobal) || mcpOperationAllowed(restricted, adminRead) ||
			mcpOperationAllowed(restricted, middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "global"}) {
			t.Errorf("global admin MCP access for %q does not match its REST scope", restricted.ID)
		}
	}
	patchSchema := ts.handler.mcpInputSchema(patchOperation)
	patchProperties := patchSchema["properties"].(map[string]any)
	for _, key := range []string{"deny_countries", "allow_countries", "unknown_behavior", "tor_behavior", "content_restrictions", "presets"} {
		if _, exists := patchProperties[key]; !exists {
			t.Errorf("GeoIP patch MCP input schema omits %q", key)
		}
	}
	restrictions := patchProperties["content_restrictions"].(map[string]any)
	restrictionValues := restrictions["additionalProperties"].(map[string]any)
	if restrictionValues["type"] != "array" || restrictionValues["items"].(map[string]any)["type"] != "string" {
		t.Fatalf("GeoIP content restriction MCP schema = %#v, want map of string arrays", restrictions)
	}
	announcementSchema := ts.handler.mcpInputSchema(announcementsPatch)["properties"].(map[string]any)
	webSchema := announcementSchema["web"].(map[string]any)
	webProperties := webSchema["properties"].(map[string]any)
	if _, exists := webProperties["announcements"]; !exists {
		t.Fatalf("announcements MCP input schema = %#v", announcementSchema)
	}
	var listed bool
	for _, tool := range ts.handler.mcpTools(adminRead) {
		if tool.Name == operation.ID {
			listed = true
			readOnly, ok := tool.Annotations["readOnlyHint"].(bool)
			if !ok || !readOnly {
				t.Fatal("GeoIP GET MCP tool is not marked read-only")
			}
		}
	}
	if !listed {
		t.Fatal("admin tools/list omits the GeoIP read operation")
	}
	for _, tool := range ts.handler.mcpTools(userRead) {
		if tool.Name == operation.ID {
			t.Fatal("regular-user tools/list exposes the operator GeoIP read operation")
		}
	}
	_, route := ts.handler.mcpRoute(adminRead, operation.ID)
	if route == nil {
		t.Fatal("admin tools/call cannot resolve the GeoIP operation")
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	_, status := ts.handler.callMCPTool(request, adminRead, "adm_example", route, map[string]json.RawMessage{
		"admin_path": json.RawMessage(`"` + adminPath + `"`),
	})
	if !dispatched || status != http.StatusOK {
		t.Fatalf("GeoIP admin handler dispatch observed=%t status=%d", dispatched, status)
	}
}
