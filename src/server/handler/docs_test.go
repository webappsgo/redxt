package handler

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/graphql"
	"github.com/webappsgo/redxt/src/swagger"
)

// documented builds a registry holding the fixed server endpoints plus
// this package's own surface, which is what a running server publishes.
func documented(t *testing.T) *swagger.Registry {
	t.Helper()

	reg := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(reg); err != nil {
		t.Fatalf("register server operations: %v", err)
	}
	if err := RegisterAPIOperations(reg); err != nil {
		t.Fatalf("register api operations: %v", err)
	}
	return reg
}

func TestTheDocumentedSurfaceIsWellFormed(t *testing.T) {
	reg := documented(t)

	if err := reg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got := reg.Len(); got < len(apiRoutes()) {
		t.Fatalf("registry holds %d operations, want at least the %d routes served", got, len(apiRoutes()))
	}
}

func TestOrgAgentReportDocumentsItsRequestBody(t *testing.T) {
	reg := documented(t)
	operation, ok := reg.Operation("orgs.agents.report")
	if !ok {
		t.Fatal("registry omitted orgs.agents.report")
	}
	if operation.RequestType != "AgentReportInput" {
		t.Fatalf("orgs.agents.report request type = %q, want AgentReportInput", operation.RequestType)
	}

	doc, err := swagger.BuildDocument(swagger.Options{
		Registry: reg, APIBasePath: "/api/v1",
		Info: swagger.DocumentInfo{Title: "redxt", Version: "test"},
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	path := doc.Paths["/api/v1/orgs/{slug}/agents/report"]
	if path.Post == nil || path.Post.RequestBody == nil {
		t.Fatal("orgs.agents.report is missing its OpenAPI request body")
	}
	if got := path.Post.RequestBody.Content["application/json"].Schema.Ref; got != "#/components/schemas/AgentReportInput" {
		t.Errorf("orgs.agents.report request schema = %q, want AgentReportInput reference", got)
	}
}

func TestBINDMigrationReportDocumentsPermissiveSettings(t *testing.T) {
	reg := documented(t)
	doc, err := swagger.BuildDocument(swagger.Options{
		Registry: reg, APIBasePath: "/api/v1",
		Info: swagger.DocumentInfo{Title: "redxt", Version: "test"},
	})
	if err != nil {
		t.Fatalf("build OpenAPI document: %v", err)
	}
	report := doc.Components.Schemas["BINDMigrationReport"]
	field, ok := report.Properties["permissive_settings"]
	if !ok || field.Type != "array" || field.Items == nil || field.Items.Type != "string" {
		t.Fatalf("BINDMigrationReport.permissive_settings schema = %+v, want string array", field)
	}
	for _, name := range report.Required {
		if name == "permissive_settings" {
			return
		}
	}
	t.Fatal("BINDMigrationReport.permissive_settings is not required")
}

func TestPublicDatasetRoutesDocumentCVEAndGenericEntries(t *testing.T) {
	reg := documented(t)
	for _, id := range []string{"data.search", "data.read"} {
		operation, ok := reg.Operation(id)
		if !ok {
			t.Fatalf("registry omitted %s", id)
		}
		if operation.ResponseKind != swagger.KindJSON || operation.ResponseType != "" {
			t.Errorf("%s response = (%q, %q), want a free-form JSON response for dataset-dependent representations", id, operation.ResponseKind, operation.ResponseType)
		}
		if !strings.Contains(operation.Description, "organization dataset") {
			t.Errorf("%s description does not mention generic organization datasets: %q", id, operation.Description)
		}
	}
	search, _ := reg.Operation("data.search")
	if !search.ResponseList {
		t.Error("data.search response is not documented as a list")
	}
}

func TestEveryServedRouteIsDocumented(t *testing.T) {
	reg := documented(t)

	for _, rt := range apiRoutes() {
		if _, ok := reg.Operation(rt.op.ID); !ok {
			t.Errorf("route %s %s is served but absent from the registry", rt.op.Method, rt.op.Path)
		}
	}
}

func TestEveryDocumentedRouteIsServed(t *testing.T) {
	ts := newTestServer(t)
	base := ts.handler.apiBase()

	// The mux is asked which pattern a request matches rather than being
	// asked to serve it. A served request cannot answer the question: a
	// mounted handler legitimately reports not found for a record that
	// does not exist, which is indistinguishable from the catch-all.
	mux := ts.handler.apiMux()

	for _, rt := range apiRoutes() {
		path := strings.NewReplacer("{", "", "}", "").Replace(rt.op.FullPath(base))
		req := httptest.NewRequest(rt.op.Method, path, nil)

		if _, pattern := mux.Handler(req); pattern == "/" {
			t.Errorf("documented route %s %s falls through to the catch-all", rt.op.Method, rt.op.Path)
		}
	}
}

func TestEveryAPIRouteClassIsPreservedByTheSharedOperationRegistry(t *testing.T) {
	reg := documented(t)
	seen := make(map[string]bool, len(apiRoutes()))

	for _, route := range apiRoutes() {
		operation := route.op
		class := operation.Class
		if class == "" {
			class = "standard"
		}
		switch class {
		case "standard", "upload", "download", "stream", "job":
		default:
			t.Errorf("route %s %s has unsupported request class %q", operation.Method, operation.Path, operation.Class)
		}
		key := operation.Method + " " + operation.FullPath("/api/v1")
		if seen[key] {
			t.Errorf("route %s is declared more than once", key)
		}
		seen[key] = true

		registered, ok := reg.Operation(operation.ID)
		if !ok {
			t.Errorf("route %s is missing from the shared operation registry", key)
			continue
		}
		if registered.Method != operation.Method || registered.FullPath("/api/v1") != operation.FullPath("/api/v1") || registered.Class != operation.Class {
			t.Errorf("route %s registry declaration changed its method, path, or class: got %s %s class %q", key, registered.Method, registered.FullPath("/api/v1"), registered.Class)
		}
	}
}

func TestAPIReferenceListsEveryRegisteredOperation(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test source file")
	}
	docPath := filepath.Join(filepath.Dir(source), "..", "..", "..", "docs", "api.md")
	doc, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read API reference %s: %v", docPath, err)
	}
	content := string(doc)
	indexStart := strings.Index(content, "## Complete REST operation index")
	if indexStart < 0 {
		t.Fatal("API reference is missing the complete REST operation index")
	}
	indexContent := content[indexStart:]

	authNames := map[swagger.Auth]string{
		swagger.AuthNone:    "Public",
		swagger.AuthBearer:  "Bearer token",
		swagger.AuthSession: "Signed-in session",
	}
	expectedRows := make(map[string]struct{})
	registry := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(registry, true, true); err != nil {
		t.Fatalf("register server API operations: %v", err)
	}
	if err := RegisterAPIOperations(registry); err != nil {
		t.Fatalf("register project API operations: %v", err)
	}
	for _, operation := range registry.Operations() {
		if operation.Scope != swagger.ScopeAPI || operation.Internal {
			continue
		}
		scope := operation.RequiredTokenScope
		if scope == "" {
			scope = "—"
		}
		summary := strings.ReplaceAll(operation.Summary, "|", "\\|")
		summary = strings.ReplaceAll(summary, "\n", " ")
		path := operation.FullPath("/api/{api_version}")
		row := "| `" + operation.Method + "` | `" + path + "` | " + authNames[operation.Auth] + " | " + scope + " | " + summary + " |"
		expectedRows[row] = struct{}{}
	}
	observedRows := make(map[string]struct{})
	for _, line := range strings.Split(indexContent, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		if _, ok := expectedRows[line]; !ok {
			t.Errorf("API reference contains an unregistered operation row %q", line)
			continue
		}
		if _, duplicate := observedRows[line]; duplicate {
			t.Errorf("API reference duplicates operation row %q", line)
		}
		observedRows[line] = struct{}{}
	}
	for row := range expectedRows {
		if _, exists := observedRows[row]; !exists {
			t.Errorf("API reference is missing registered operation row %q", row)
		}
	}
}

func TestOperationIdentifiersAreUnique(t *testing.T) {
	seen := make(map[string]bool, len(apiRoutes()))

	for _, rt := range apiRoutes() {
		if seen[rt.op.ID] {
			t.Errorf("operation id %q is declared twice", rt.op.ID)
		}
		seen[rt.op.ID] = true
	}
}

func TestRoutesFollowThePathRules(t *testing.T) {
	for _, rt := range apiRoutes() {
		path := rt.op.Path

		if path != strings.ToLower(path) {
			t.Errorf("route %s is not lowercase", path)
		}
		if strings.HasSuffix(path, "/") {
			t.Errorf("route %s ends with a trailing slash", path)
		}
		if strings.Contains(path, "_") && !strings.Contains(path, "{") {
			t.Errorf("route %s uses an underscore where a hyphen belongs", path)
		}
		if rt.op.Scope != swagger.ScopeAPI {
			t.Errorf("route %s is not in the versioned api scope", path)
		}
	}
}

func TestCredentialChangingRoutesRefuseTokens(t *testing.T) {
	// A route that changes how the account authenticates must demand a
	// browser session. Were a token enough, a leaked token could rotate
	// the password or the second factor and take the account outright.
	sessionOnly := map[string]bool{
		"users.password.change":       true,
		"users.email.change":          true,
		"users.twofactor.start":       true,
		"users.twofactor.confirm":     true,
		"users.twofactor.acknowledge": true,
		"users.twofactor.disable":     true,
		"users.tokens.issue":          true,
		"users.tokens.revoke":         true,
	}

	for _, rt := range apiRoutes() {
		if sessionOnly[rt.op.ID] && rt.op.Auth != swagger.AuthSession {
			t.Errorf("%s accepts %v, want a session", rt.op.ID, rt.op.Auth)
		}
	}
}

func TestNoCredentialMaterialIsDocumentedAsReadable(t *testing.T) {
	// A hash, a seed, or a secret has no business in a stored record's
	// documented shape. The enrollment and issue responses are the sole
	// exceptions: they serve their material once and never again.
	oncePerLifetime := map[string]bool{
		"TwoFactorEnrollment":   true,
		"RecoveryKeyEnrollment": true,
		"IssuedToken":           true,
		"IssuedInvite":          true,
		"TSIGKeyCreated":        true,
	}
	forbidden := []string{"password", "hash", "secret", "seed"}

	for _, tp := range apiTypes {
		if tp.Input || oncePerLifetime[tp.Name] {
			continue
		}
		for _, f := range tp.Fields {
			for _, word := range forbidden {
				if strings.Contains(f.Name, word) {
					t.Errorf("type %s exposes field %q", tp.Name, f.Name)
				}
			}
		}
	}
}

func TestTheGraphSchemaDerivesFromTheSameSurface(t *testing.T) {
	reg := documented(t)

	schema, err := graphql.BuildSchema(reg, "/api/v1")
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}

	// Only public, non-binary reads become GraphQL query fields.
	for _, rt := range apiRoutes() {
		_, found := schema.Lookup(graphql.OperationQuery, reg.GraphQLName(rt.op.ID))
		if rt.op.IsGraphQLRead() && !found {
			t.Errorf("public read operation %s is missing from the GraphQL query root", rt.op.ID)
		}
		if !rt.op.IsGraphQLRead() && found {
			t.Errorf("non-public read operation %s appears in the GraphQL query root", rt.op.ID)
		}
	}
	if len(schema.Mutations) != 0 {
		t.Errorf("GraphQL has %d mutation fields, want none", len(schema.Mutations))
	}
	if len(schema.Scalars) != 0 {
		t.Errorf("GraphQL exposes custom scalars %v; public reads must use typed fields", schema.Scalars)
	}
	privacy, ok := schema.Type("PublicPrivacyPage")
	if !ok {
		t.Fatal("GraphQL schema is missing PublicPrivacyPage")
	}
	var cookies graphql.TypeField
	for _, field := range privacy.Fields {
		if field.Name == "cookies" {
			cookies = field
			break
		}
	}
	if !cookies.AdditionalProperties || cookies.Type != "[PublicPrivacyPageCookiesEntry!]!" {
		t.Errorf("privacy cookies field = %+v, want a required typed map-entry list", cookies)
	}
	entry, ok := schema.Type("PublicPrivacyPageCookiesEntry")
	if !ok {
		t.Fatal("GraphQL schema is missing the privacy cookie map entry type")
	}
	entryFields := make(map[string]string, len(entry.Fields))
	for _, field := range entry.Fields {
		entryFields[field.Name] = field.Type
	}
	if entryFields["key"] != "String!" || entryFields["value"] != "PrivacyCookie!" {
		t.Errorf("privacy cookie entry fields = %v, want key String! and value PrivacyCookie!", entryFields)
	}

	if sdl := schema.SDL(); sdl == "" {
		t.Fatal("schema renders no SDL")
	}
}
