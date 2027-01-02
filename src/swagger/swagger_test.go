// Package swagger tests — cover the registry contract, the generated
// OpenAPI document, and the two HTTP handlers required by AI.md PART 14.
//
// Every assertion is deterministic. Go map iteration order is random, so
// anything derived from a map is either sorted first or checked by
// membership rather than by order.

package swagger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// testAPIBase is a deliberately unusual API prefix. PART 14 forbids
// assuming a version, so the tests prove the generated document follows
// whatever prefix the caller supplies.
const testAPIBase = "/api/v9"

func TestGraphQLExcludesCookieWritingGET(t *testing.T) {
	read := Operation{Method: http.MethodGet, Auth: AuthNone}
	if !read.IsGraphQLRead() {
		t.Fatal("ordinary public GET was excluded from GraphQL")
	}
	read.CookieWrite = true
	if read.IsGraphQLRead() {
		t.Fatal("cookie-writing GET was exposed as a GraphQL query")
	}
	read.CookieWrite = false
	read.Personalized = true
	if read.IsGraphQLRead() {
		t.Fatal("personalized GET was exposed as a GraphQL query")
	}
	read.Personalized = false
	read.Redirect = true
	if read.IsGraphQLRead() {
		t.Fatal("redirect-only GET was exposed as a GraphQL query")
	}
	read.Redirect = false
	read.GraphQLExcluded = true
	if read.IsGraphQLRead() {
		t.Fatal("public GET with an untyped response was exposed as a GraphQL query")
	}
}

func TestBuildDocumentFiltersUnmountedConditionalOperations(t *testing.T) {
	registry := NewRegistry()
	if err := registry.Register(Operation{
		ID: "auth.ldap.test", Method: http.MethodPost, Scope: ScopeAPI,
		Path: "/server/auth/ldap/{provider}/test", Tag: "auth", Auth: AuthBearer,
		Params:  []Param{{Name: "provider", In: ParamPath, Kind: KindString, Required: true}},
		Summary: "Test LDAP provider", ResponseKind: KindJSON,
		MountedWhen: "auth.ldap.has_enabled_provider",
	}); err != nil {
		t.Fatal(err)
	}
	options := Options{
		Registry: registry, APIBasePath: testAPIBase,
		Info:      DocumentInfo{Title: "redxt", Version: "test"},
		IsMounted: func(string) bool { return false },
	}
	document, err := BuildDocument(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := document.Paths[testAPIBase+"/server/auth/ldap/{provider}/test"]; exists {
		t.Fatal("OpenAPI document included a conditional operation while its route was unmounted")
	}
	options.IsMounted = func(string) bool { return true }
	document, err = BuildDocument(options)
	if err != nil {
		t.Fatal(err)
	}
	operation := document.Paths[testAPIBase+"/server/auth/ldap/{provider}/test"].Post
	if operation == nil || operation.MountedWhen != "auth.ldap.has_enabled_provider" {
		t.Fatalf("mounted operation = %+v", operation)
	}
}

func TestAdminUserOperationsAreRegisteredOnlyWhenEnabled(t *testing.T) {
	disabled := NewRegistry()
	if err := RegisterServerOperations(disabled); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"admin.users.list", "admin.users.create", "admin.domains.list", "admin.domains.get", "admin.domains.delete", "admin.domains.suspend", "admin.domains.unsuspend", "admin.domains.ssl.renew", "users.agents.binary", "org.agents.binary"} {
		if _, ok := disabled.Operation(id); ok {
			t.Errorf("disabled user subsystem registered %q", id)
		}
	}
	if _, ok := disabled.Type("AdminUserListItem"); ok {
		t.Fatal("disabled user subsystem registered AdminUserListItem")
	}

	enabled := NewRegistry()
	if err := RegisterServerOperations(enabled, true, true); err != nil {
		t.Fatal(err)
	}
	if err := enabled.Validate(); err != nil {
		t.Fatalf("enabled user documentation is invalid: %v", err)
	}
	for _, id := range []string{"admin.users.list", "admin.users.create", "admin.domains.list", "admin.domains.get", "admin.domains.delete", "admin.domains.suspend", "admin.domains.unsuspend", "admin.domains.ssl.renew", "users.agents.binary", "org.agents.binary"} {
		if _, ok := enabled.Operation(id); !ok {
			t.Errorf("enabled user subsystem omitted %q", id)
		}
	}
	if operation, ok := enabled.Operation("users.agents.binary"); !ok || operation.Path != "/users/agents/agent/binaries/{filename}" || operation.Auth != AuthBearer || operation.Binary != "application/octet-stream" {
		t.Errorf("user agent binary contract = %+v, present = %t", operation, ok)
	}
	if operation, ok := enabled.Operation("org.agents.binary"); !ok || operation.Path != "/orgs/{slug}/agents/agent/binaries/{filename}" || operation.Auth != AuthBearer || operation.RequiredTokenScope != "agent" || operation.Binary != "application/octet-stream" {
		t.Errorf("organization agent binary contract = %+v, present = %t", operation, ok)
	}
	if _, ok := enabled.Type("AdminUserListItem"); !ok {
		t.Fatal("enabled user subsystem omitted AdminUserListItem")
	}
	if _, ok := enabled.Type("AdminCustomDomainDetail"); !ok {
		t.Fatal("enabled user subsystem omitted AdminCustomDomainDetail")
	}
	if operation, ok := enabled.Operation("admin.domains.ssl.renew"); !ok || operation.Path != "/server/{admin_path}/domains/{domain}/ssl/renew" || operation.RequiredTokenScope != "global" {
		t.Errorf("admin domain renewal contract = %+v, present = %t", operation, ok)
	}
	doc, err := BuildDocument(Options{Registry: enabled, Info: DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: testAPIBase})
	if err != nil {
		t.Fatalf("BuildDocument with organizations: %v", err)
	}
	path := testAPIBase + "/orgs/{slug}/agents/agent/binaries/{filename}"
	item, ok := doc.Paths[path]
	if !ok || item.Get == nil {
		t.Fatalf("organization agent binary path missing from OpenAPI: %+v", item)
	}
	mediaType, ok := item.Get.Responses["200"].Content["application/octet-stream"]
	if !ok || mediaType.Schema.Type != "string" || mediaType.Schema.Format != "binary" {
		t.Errorf("organization agent binary response = %#v, want application/octet-stream binary", item.Get.Responses["200"].Content)
	}
}

func TestAdminReadOperationsAreRegisteredForMCPAndOpenAPI(t *testing.T) {
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := map[string]struct {
		path     string
		response string
	}{
		"admin.updates.get":       {"/server/{admin_path}/updates", "AdminUpdateStatus"},
		"admin.blocklists.list":   {"/server/{admin_path}/network/blocklists", "AdminBlocklistSummary"},
		"admin.blocklists.stats":  {"/server/{admin_path}/network/blocklists/stats", "AdminBlocklistStats"},
		"admin.network.geoip.get": {"/server/{admin_path}/network/geoip", "AdminGeoIPSettings"},
		"admin.branding.get":      {"/server/{admin_path}/branding", "AdminBrandingResponse"},
		"admin.url.settings.get":  {"/server/{admin_path}/url/settings", "AdminURLSettings"},
	}
	for id, expected := range want {
		operation, ok := r.Operation(id)
		if !ok {
			t.Errorf("registry omitted %q", id)
			continue
		}
		if operation.Method != http.MethodGet || operation.Path != expected.path || operation.Tag != "admin" || operation.Auth != AuthBearer || operation.RequestType != "" || operation.ResponseType != expected.response {
			t.Errorf("operation %q = %+v", id, operation)
		}
		if _, ok := r.Type(expected.response); !ok {
			t.Errorf("operation %q references missing response type %q", id, expected.response)
		}
	}
	status, ok := r.Type("AdminUpdateStatus")
	if !ok {
		t.Fatal("registry omitted AdminUpdateStatus")
	}
	for _, field := range status.Fields {
		if field.Name == "staged" {
			schema := fieldSchema(field)
			if field.Kind != KindString || !field.Required || !field.Nullable || len(schema.AnyOf) != 2 || schema.AnyOf[0].Type != "string" || schema.AnyOf[1].Type != "null" {
				t.Fatalf("staged update schema = %+v, want a present nullable string", field)
			}
			return
		}
	}
	t.Fatal("AdminUpdateStatus omitted staged")
}

func TestAdminGeoIPOperationSchemaMatchesResponse(t *testing.T) {
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	doc, err := BuildDocument(Options{
		Registry: r, Info: DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: testAPIBase,
	})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	path := doc.Paths[testAPIBase+"/server/{admin_path}/network/geoip"]
	if path.Get == nil || path.Get.OperationID != "admin.network.geoip.get" {
		t.Fatalf("GeoIP OpenAPI operation = %+v", path.Get)
	}
	settings := doc.Components.Schemas["AdminGeoIPSettings"]
	for _, name := range []string{"deny_countries", "allow_countries", "unknown_behavior", "tor_behavior", "content_restrictions", "presets", "databases"} {
		if _, ok := settings.Properties[name]; !ok {
			t.Errorf("AdminGeoIPSettings omitted %q", name)
		}
	}
	for _, name := range []string{"content_restrictions", "presets"} {
		field := settings.Properties[name]
		if field.Type != "object" || field.AdditionalProperties == nil || field.AdditionalProperties.Type != "array" || field.AdditionalProperties.Items == nil || field.AdditionalProperties.Items.Type != "string" {
			t.Errorf("AdminGeoIPSettings.%s schema = %+v, want string-array map", name, field)
		}
	}
	databases := settings.Properties["databases"]
	if databases.Type != "array" || databases.Items == nil || databases.Items.Ref != "#/components/schemas/AdminGeoIPDatabaseState" {
		t.Errorf("AdminGeoIPSettings.databases schema = %+v", databases)
	}
}

func TestAdminAgentAddressFieldsAreDocumented(t *testing.T) {
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	for _, typeName := range []string{"AdminAgent", "AdminAgentHeartbeatInput"} {
		object, ok := r.Type(typeName)
		if !ok {
			t.Fatalf("registered type %q is missing", typeName)
		}
		fields := make(map[string]Field, len(object.Fields))
		for _, field := range object.Fields {
			fields[field.Name] = field
		}
		for _, name := range []string{"network_addresses", "public_addresses"} {
			field, ok := fields[name]
			if !ok || field.Kind != KindString || !field.List {
				t.Errorf("%s.%s = %+v, want string list", typeName, name, field)
			}
		}
	}
}

func TestBootAssetUploadDocumentsMultipartBinaryPart(t *testing.T) {
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	doc, err := BuildDocument(Options{
		Registry: r, Info: DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: testAPIBase,
	})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	path := doc.Paths[testAPIBase+"/server/{admin_path}/boot-assets"]
	if path.Post == nil || path.Post.RequestBody == nil {
		t.Fatal("boot asset upload operation has no request body")
	}
	media, ok := path.Post.RequestBody.Content["multipart/form-data"]
	if !ok || media.Schema.Ref != "#/components/schemas/AdminBootAssetUploadInput" {
		t.Fatalf("boot asset upload request media = %+v, want multipart AdminBootAssetUploadInput", media)
	}
	file := doc.Components.Schemas["AdminBootAssetUploadInput"].Properties["file"]
	if file.Type != "string" || file.Format != "binary" {
		t.Fatalf("boot asset upload file schema = %+v, want string/binary", file)
	}
}

// newTestRegistry returns a registry holding the fixed server operations
// plus a small object surface with a path parameter and a request body.
func newTestRegistry(t *testing.T) *Registry {
	t.Helper()
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	if err := r.RegisterType(ObjectType{
		Name:        "Widget",
		Description: "A widget.",
		Fields: []Field{
			{Name: "id", Kind: KindString, Required: true, Description: "Identifier."},
			{Name: "size", Kind: KindInt, Description: "Size in units."},
			{Name: "labels", AdditionalProperties: true, ValueKind: KindString, Required: true},
		},
	}); err != nil {
		t.Fatalf("RegisterType: %v", err)
	}
	ops := []Operation{
		{
			ID:           "widget.get",
			Method:       "GET",
			Scope:        ScopeAPI,
			Path:         "/widget/{id}",
			Summary:      "Fetch a widget",
			Tag:          "widget",
			Auth:         AuthNone,
			Params:       []Param{{Name: "id", In: ParamPath, Kind: KindString, Required: true, Description: "Identifier."}},
			ResponseKind: KindObject,
			ResponseType: "Widget",
		},
		{
			ID:           "widget.create",
			Method:       "POST",
			Scope:        ScopeAPI,
			Path:         "/widget",
			Summary:      "Create a widget",
			Tag:          "widget",
			Auth:         AuthBearer,
			RequestType:  "Widget",
			ResponseKind: KindObject,
			ResponseType: "Widget",
		},
	}
	for _, op := range ops {
		if err := r.Register(op); err != nil {
			t.Fatalf("Register %q: %v", op.ID, err)
		}
	}
	return r
}

// newTestOptions returns options wired to a fresh test registry.
func newTestOptions(t *testing.T) Options {
	t.Helper()
	return Options{
		Registry:      newTestRegistry(t),
		Info:          DocumentInfo{Title: "redxt", Version: "0.0.1"},
		APIBasePath:   testAPIBase,
		SpecPath:      testAPIBase + "/server/swagger",
		GraphQLUIPath: "/server/docs/graphql",
		Theme:         ThemeAuto,
	}
}

func TestKindOpenAPIType(t *testing.T) {
	cases := []struct {
		name       string
		kind       Kind
		wantType   string
		wantFormat string
	}{
		{name: "string", kind: KindString, wantType: "string"},
		{name: "int", kind: KindInt, wantType: "integer", wantFormat: "int64"},
		{name: "float", kind: KindFloat, wantType: "number", wantFormat: "double"},
		{name: "bool", kind: KindBool, wantType: "boolean"},
		{name: "time", kind: KindTime, wantType: "string", wantFormat: "date-time"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotFormat := tc.kind.OpenAPIType()
			if gotType != tc.wantType || gotFormat != tc.wantFormat {
				t.Fatalf("OpenAPIType() = %q, %q; want %q, %q", gotType, gotFormat, tc.wantType, tc.wantFormat)
			}
		})
	}
}

func TestOperationFullPath(t *testing.T) {
	cases := []struct {
		name string
		op   Operation
		want string
	}{
		{
			name: "api scope takes the prefix",
			op:   Operation{Scope: ScopeAPI, Path: "/server/healthz"},
			want: testAPIBase + "/server/healthz",
		},
		{
			name: "root scope is verbatim",
			op:   Operation{Scope: ScopeRoot, Path: "/api/autodiscover"},
			want: "/api/autodiscover",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.op.FullPath(testAPIBase); got != tc.want {
				t.Fatalf("FullPath() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOperationGraphQLName(t *testing.T) {
	cases := []struct {
		id   string
		want string
	}{
		{id: "server.healthz", want: "serverHealthz"},
		{id: "server.metrics.service", want: "serverMetricsService"},
		{id: "server.cliBinary", want: "serverCliBinary"},
		{id: "widget-create", want: "widgetCreate"},
		{id: "widget_list", want: "widgetList"},
		{id: "getHealth", want: "health"},
		{id: "listItems", want: "items"},
		{id: "readItem", want: "item"},
		{id: "fetchItem", want: "item"},
		{id: "widget.get", want: "widgetGet"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			if got := (Operation{ID: tc.id}).GraphQLName(); got != tc.want {
				t.Fatalf("GraphQLName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRegisteredHealthGraphQLFieldUsesCanonicalName(t *testing.T) {
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	if got := r.GraphQLName("server.healthz"); got != "health" {
		t.Fatalf("GraphQLName(server.healthz) = %q, want health", got)
	}
}

func TestRegisteredAdminMFADocumentationIncludesPasskeyContracts(t *testing.T) {
	r := NewRegistry()
	if err := RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, id := range []string{
		"admin.profile.security",
		"admin.profile.security.passkey.setup",
		"admin.profile.security.passkey.register",
		"admin.profile.security.passkey.rename",
		"admin.profile.security.passkey.revoke",
		"admin.profile.security.recoveryKeys.ack",
		"admin.profile.security.totp.verify",
	} {
		if _, ok := r.Operation(id); !ok {
			t.Errorf("missing admin MFA operation %q", id)
		}
	}
	view, ok := r.Type("AdminPasskeyView")
	if !ok || len(view.Fields) != 4 || view.Fields[0].Name != "id" || view.Fields[0].Kind != KindString {
		t.Fatalf("AdminPasskeyView = %+v, exists=%t", view, ok)
	}
	doc, err := BuildDocument(Options{Registry: r, Info: DocumentInfo{Title: "redxt", Version: "test"}, APIBasePath: testAPIBase})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	path := "/api/v9/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}"
	item, ok := doc.Paths[path]
	if !ok || item.Patch == nil || item.Delete == nil {
		t.Fatalf("admin passkey management path is missing PATCH/DELETE: %+v", item)
	}
}

func TestRegistryGraphQLNameRetainsVerbOnCollision(t *testing.T) {
	r := NewRegistry()
	for _, op := range []Operation{
		{ID: "getHealth", Method: "GET", Scope: ScopeAPI, Path: "/health", Summary: "Health", Auth: AuthNone, ResponseKind: KindString},
		{ID: "health", Method: "GET", Scope: ScopeAPI, Path: "/health/status", Summary: "Health status", Auth: AuthNone, ResponseKind: KindString},
	} {
		if err := r.Register(op); err != nil {
			t.Fatalf("Register(%q): %v", op.ID, err)
		}
	}
	if got := r.GraphQLName("health"); got != "health" {
		t.Errorf("GraphQLName(health) = %q, want health", got)
	}
	if got := r.GraphQLName("getHealth"); got != "getHealth" {
		t.Errorf("GraphQLName(getHealth) = %q, want getHealth", got)
	}
}

func TestRegistryRegisterRejects(t *testing.T) {
	valid := Operation{
		ID:           "widget.list",
		Method:       "GET",
		Scope:        ScopeAPI,
		Path:         "/widget",
		Summary:      "List widgets",
		Auth:         AuthNone,
		ResponseKind: KindString,
		ResponseList: true,
	}
	mutate := func(f func(*Operation)) Operation {
		op := valid
		f(&op)
		return op
	}
	cases := []struct {
		name    string
		op      Operation
		wantErr bool
	}{
		{name: "valid", op: valid},
		{name: "empty id", op: mutate(func(o *Operation) { o.ID = "" }), wantErr: true},
		{name: "bad method", op: mutate(func(o *Operation) { o.Method = "FETCH" }), wantErr: true},
		{name: "bad scope", op: mutate(func(o *Operation) { o.Scope = Scope("elsewhere") }), wantErr: true},
		{name: "relative path", op: mutate(func(o *Operation) { o.Path = "widget" }), wantErr: true},
		{name: "no summary", op: mutate(func(o *Operation) { o.Summary = "" }), wantErr: true},
		{name: "object response without type", op: mutate(func(o *Operation) { o.ResponseKind = KindObject }), wantErr: true},
		{name: "response type without object kind", op: mutate(func(o *Operation) { o.ResponseType = "Widget" }), wantErr: true},
		{name: "non-success status", op: mutate(func(o *Operation) { o.SuccessStatus = http.StatusBadRequest }), wantErr: true},
		{name: "object parameter", op: mutate(func(o *Operation) {
			o.Params = []Param{{Name: "body", In: ParamQuery, Kind: KindObject}}
		}), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := NewRegistry().Register(tc.op)
			if tc.wantErr && err == nil {
				t.Fatal("Register() succeeded, want an error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Register() = %v, want success", err)
			}
		})
	}
}

func TestPaginatedSuccessSchemaIncludesStandardMetadata(t *testing.T) {
	schema := successSchema(Operation{ResponseKind: KindString, ResponseList: true, Paginated: true})
	if schema.Properties["pagination"].Type != "object" {
		t.Fatalf("pagination schema = %+v", schema.Properties["pagination"])
	}
	pagination := schema.Properties["pagination"]
	for _, name := range []string{"page", "limit", "total", "pages"} {
		if _, ok := pagination.Properties[name]; !ok {
			t.Errorf("pagination schema is missing %q", name)
		}
	}
	for _, name := range []string{"ok", "data", "pagination"} {
		found := false
		for _, required := range schema.Required {
			found = found || required == name
		}
		if !found {
			t.Errorf("success schema does not require %q", name)
		}
	}
}

func TestNoContentSuccessStatusHasNoSchema(t *testing.T) {
	op := Operation{
		ID: "widget.delete", Method: http.MethodDelete, Scope: ScopeAPI,
		Path: "/widget/{id}", Summary: "Delete widget", Auth: AuthSession,
		ResponseKind: KindJSON, SuccessStatus: http.StatusNoContent,
	}
	if err := validateOperation(op); err != nil {
		t.Fatalf("validateOperation: %v", err)
	}
	response := operationObject(op).Responses["204"]
	if len(response.Content) != 0 {
		t.Fatalf("204 response content = %#v, want no content", response.Content)
	}
	if _, ok := operationObject(op).Responses["200"]; ok {
		t.Fatal("204 operation also generated a 200 response")
	}
}

func TestOperationRejectsUnknownRequestClass(t *testing.T) {
	op := Operation{
		ID: "asset.read", Method: http.MethodGet, Scope: ScopeAPI,
		Path: "/assets/{id}", Summary: "Read asset", Auth: AuthBearer,
		ResponseKind: KindJSON, Class: "transfer",
	}
	if err := validateOperation(op); err == nil {
		t.Fatal("operation with unknown request class unexpectedly validated")
	}
	op.Class = "download"
	if err := validateOperation(op); err != nil {
		t.Fatalf("operation with download class: %v", err)
	}
}

func TestAcceptedBodylessSuccessHasNoOpenAPISchema(t *testing.T) {
	op := Operation{
		ID: "geoip.update", Method: http.MethodPost, Scope: ScopeAPI,
		Path: "/geoip/update", Summary: "Refresh GeoIP databases", Auth: AuthBearer,
		ResponseKind: KindJSON, SuccessStatus: http.StatusAccepted, ResponseBodyless: true,
		ErrorStatuses: []int{http.StatusConflict},
	}
	if err := validateOperation(op); err != nil {
		t.Fatalf("validateOperation: %v", err)
	}
	response := operationObject(op).Responses["202"]
	if len(response.Content) != 0 {
		t.Fatalf("202 response content = %#v, want no content", response.Content)
	}
	if conflict := operationObject(op).Responses["409"]; len(conflict.Content) == 0 {
		t.Fatal("declared 409 response has no error envelope schema")
	}
	op.ResponseType = "UnexpectedBody"
	if err := validateOperation(op); err == nil {
		t.Fatal("bodyless operation with response schema unexpectedly validated")
	}
}

func TestRegistryRejectsDuplicates(t *testing.T) {
	op := Operation{
		ID:           "widget.list",
		Method:       "GET",
		Scope:        ScopeAPI,
		Path:         "/widget",
		Summary:      "List widgets",
		Auth:         AuthNone,
		ResponseKind: KindString,
	}
	r := NewRegistry()
	if err := r.Register(op); err != nil {
		t.Fatalf("first Register: %v", err)
	}
	if err := r.Register(op); err == nil {
		t.Fatal("duplicate ID was accepted")
	}
	renamed := op
	renamed.ID = "widget.other"
	if err := r.Register(renamed); err == nil {
		t.Fatal("duplicate method and path pair was accepted")
	}
}

func TestRegistryValidateCatchesUndeclaredPathParam(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(Operation{
		ID:           "widget.get",
		Method:       "GET",
		Scope:        ScopeAPI,
		Path:         "/widget/{id}",
		Summary:      "Fetch a widget",
		Auth:         AuthNone,
		ResponseKind: KindString,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := r.Validate(); err == nil {
		t.Fatal("Validate() accepted a path parameter that was never declared")
	}
}

func TestRegistryOperationsAreSorted(t *testing.T) {
	r := newTestRegistry(t)
	ops := r.Operations()
	ids := make([]string, 0, len(ops))
	for _, op := range ops {
		ids = append(ids, op.ID)
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("Operations() returned unsorted IDs: %v", ids)
	}
	types := r.Types()
	names := make([]string, 0, len(types))
	for _, tp := range types {
		names = append(names, tp.Name)
	}
	if !sort.StringsAreSorted(names) {
		t.Fatalf("Types() returned unsorted names: %v", names)
	}
}

func TestBuildDocumentShape(t *testing.T) {
	doc, err := BuildDocument(newTestOptions(t))
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	if doc.OpenAPI != OpenAPIVersion {
		t.Fatalf("openapi = %q, want %q", doc.OpenAPI, OpenAPIVersion)
	}
	if doc.Info.Title != "redxt" || doc.Info.Version != "0.0.1" {
		t.Fatalf("info = %+v, want the supplied title and version", doc.Info)
	}

	wantPaths := []string{
		testAPIBase + "/server/healthz",
		testAPIBase + "/cli/binaries/{filename}",
		testAPIBase + "/agent/binaries/{filename}",
		testAPIBase + "/widget",
		testAPIBase + "/widget/{id}",
		"/api/autodiscover",
	}
	for _, path := range wantPaths {
		if _, ok := doc.Paths[path]; !ok {
			t.Errorf("paths is missing %q", path)
		}
	}
	for _, path := range []string{testAPIBase + "/server/metrics", testAPIBase + "/server/metrics/{service}"} {
		if _, ok := doc.Paths[path]; ok {
			t.Errorf("internal metrics path %q appeared in OpenAPI", path)
		}
	}
	if item := doc.Paths[testAPIBase+"/widget"]; item.Post == nil || item.Post.OperationID != "widget.create" {
		t.Errorf("POST %s/widget is missing its operation", testAPIBase)
	}
	if item := doc.Paths[testAPIBase+"/widget/{id}"]; item.Get == nil || len(item.Get.Parameters) != 1 {
		t.Errorf("GET %s/widget/{id} is missing its path parameter", testAPIBase)
	}
	for _, path := range []string{testAPIBase + "/cli/binaries/{filename}", testAPIBase + "/agent/binaries/{filename}"} {
		item := doc.Paths[path]
		if item.Get == nil {
			t.Errorf("GET %s is missing its binary operation", path)
			continue
		}
		mediaType, ok := item.Get.Responses["200"].Content["application/octet-stream"]
		if !ok || mediaType.Schema.Type != "string" || mediaType.Schema.Format != "binary" {
			t.Errorf("GET %s response = %#v, want application/octet-stream binary", path, item.Get.Responses["200"].Content)
		}
	}

	for _, name := range []string{ErrorEnvelopeName, "Widget", "HealthStatus", "AutodiscoverInfo"} {
		if _, ok := doc.Components.Schemas[name]; !ok {
			t.Errorf("components.schemas is missing %q", name)
		}
	}
	widgetSchema := doc.Components.Schemas["Widget"]
	labelsSchema, ok := widgetSchema.Properties["labels"]
	if !ok || labelsSchema.Type != "object" || labelsSchema.AdditionalProperties == nil || labelsSchema.AdditionalProperties.Type != "string" {
		t.Errorf("Widget.labels schema = %#v, want an object with string additionalProperties", labelsSchema)
	}
	checksSchema := doc.Components.Schemas["HealthChecks"]
	if checksSchema.AdditionalProperties == nil || checksSchema.AdditionalProperties.Type != "string" {
		t.Errorf("HealthChecks schema = %#v, want string-valued registered checks", checksSchema)
	}
	statsSchema := doc.Components.Schemas["HealthStats"]
	if statsSchema.AdditionalProperties == nil || statsSchema.AdditionalProperties.Type != "integer" {
		t.Errorf("HealthStats schema = %#v, want integer-valued registered counters", statsSchema)
	}
	if _, ok := doc.Components.SecuritySchemes[AuthBearer.SecuritySchemeName()]; !ok {
		t.Error("components.securitySchemes is missing the bearer scheme")
	}

	tags := make([]string, 0, len(doc.Tags))
	for _, tag := range doc.Tags {
		tags = append(tags, tag.Name)
	}
	if !sort.StringsAreSorted(tags) {
		t.Fatalf("tags are not sorted: %v", tags)
	}
}

func TestBuildDocumentRejectsIncompleteOptions(t *testing.T) {
	cases := []struct {
		name  string
		amend func(*Options)
	}{
		{name: "no registry", amend: func(o *Options) { o.Registry = nil }},
		{name: "no base path", amend: func(o *Options) { o.APIBasePath = "" }},
		{name: "relative base path", amend: func(o *Options) { o.APIBasePath = "api" }},
		{name: "no title", amend: func(o *Options) { o.Info.Title = "" }},
		{name: "no version", amend: func(o *Options) { o.Info.Version = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := newTestOptions(t)
			tc.amend(&o)
			if _, err := BuildDocument(o); err == nil {
				t.Fatal("BuildDocument() succeeded, want an error")
			}
		})
	}
}

func TestMarshalDocumentIsValidJSON(t *testing.T) {
	doc, err := BuildDocument(newTestOptions(t))
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	body, err := MarshalDocument(doc)
	if err != nil {
		t.Fatalf("MarshalDocument: %v", err)
	}
	if !strings.HasSuffix(string(body), "\n") {
		t.Error("the marshalled document does not end with a newline")
	}

	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("the marshalled document is not valid JSON: %v", err)
	}
	for _, key := range []string{"openapi", "info", "paths", "components"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("the document is missing the top level key %q", key)
		}
	}

	again, err := MarshalDocument(doc)
	if err != nil {
		t.Fatalf("second MarshalDocument: %v", err)
	}
	if string(again) != string(body) {
		t.Error("marshalling the same document twice produced different bytes")
	}
}

func TestSpecHandler(t *testing.T) {
	h, err := NewSpecHandler(newTestOptions(t))
	if err != nil {
		t.Fatalf("NewSpecHandler: %v", err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, testAPIBase+"/server/swagger", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("GET content type = %q, want the JSON media type", ct)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("the served document is not valid JSON: %v", err)
	}
	getLength := rec.Body.Len()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, testAPIBase+"/server/swagger", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != strconv.Itoa(getLength) {
		t.Errorf("HEAD status=%d content-length=%q body=%q; GET length=%d", rec.Code, rec.Header().Get("Content-Length"), rec.Body.String(), getLength)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, testAPIBase+"/server/swagger", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("POST Allow header = %q, want %q", allow, "GET, HEAD")
	}
}

func TestSpecHandlerResolvesServerURLPerRequest(t *testing.T) {
	opts := newTestOptions(t)
	opts.ServerURL = func(req *http.Request) string { return "https://" + req.Host + "/mounted" }
	h, err := NewSpecHandler(opts)
	if err != nil {
		t.Fatalf("NewSpecHandler: %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://node-a.example"+testAPIBase+"/server/swagger", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", rec.Code, http.StatusOK)
	}
	var doc Document
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding OpenAPI document: %v", err)
	}
	if len(doc.Servers) != 1 || doc.Servers[0].URL != "https://node-a.example/mounted" {
		t.Errorf("servers = %+v, want request-specific URL", doc.Servers)
	}
}

func TestUIHandlerIsSelfContained(t *testing.T) {
	opts := newTestOptions(t)
	opts.URLPath = func(_ *http.Request, path string) string { return "/mounted" + path }
	opts.ServerURL = func(_ *http.Request) string { return "https://docs.example/mounted" }
	if err := opts.Registry.Register(Operation{
		ID:           "widget.delete",
		Method:       "DELETE",
		Scope:        ScopeAPI,
		Path:         "/widget/{id}",
		Summary:      "Delete a widget",
		Auth:         AuthNone,
		Params:       []Param{{Name: "id", In: ParamPath, Kind: KindString, Required: true}},
		ResponseKind: KindString,
	}); err != nil {
		t.Fatalf("register public write: %v", err)
	}
	h, err := NewUIHandler(opts)
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("content type = %q, want the HTML media type", ct)
	}

	page := rec.Body.String()
	for _, forbidden := range []string{"src=\"http://", "src=\"https://", "//cdn", "<script", "src="} {
		if strings.Contains(page, forbidden) {
			t.Errorf("the page contains %q, which a strict CSP forbids", forbidden)
		}
	}
	for _, want := range []string{"<style>", "--dark-bg", "prefers-color-scheme", "/mounted" + testAPIBase + "/server/swagger", "/mounted/server/docs/graphql", "/mounted" + testAPIBase + "/server/healthz", "https://docs.example/mounted" + testAPIBase + "/server/healthz", testAPIBase + "/widget", "<code>widgetGet</code>", "— (authentication required)", "— (binary response)", "— (state-changing operation)"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page is missing %q", want)
		}
	}
}

func TestThemeClass(t *testing.T) {
	cases := []struct {
		pref string
		want string
	}{
		{pref: ThemeDark, want: "theme-dark"},
		{pref: ThemeLight, want: "theme-light"},
		{pref: ThemeAuto, want: "theme-auto"},
		{pref: "", want: "theme-auto"},
		{pref: "solarized", want: "theme-auto"},
	}
	for _, tc := range cases {
		t.Run("pref="+tc.pref, func(t *testing.T) {
			if got := ThemeClass(tc.pref); got != tc.want {
				t.Fatalf("ThemeClass(%q) = %q, want %q", tc.pref, got, tc.want)
			}
		})
	}
}

func TestCSSDefinesEveryUsedToken(t *testing.T) {
	css := CSS()
	for _, token := range []string{"--bg", "--text", "--border", "--accent", "--get", "--post", "--btn-bg", "--tint"} {
		if !strings.Contains(css, token+":") {
			t.Errorf("the stylesheet uses %s without defining it", token)
		}
	}
	if strings.Count(css, "#") == 0 {
		t.Error("the stylesheet defines no palette values")
	}
}
