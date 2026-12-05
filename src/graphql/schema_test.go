// Package graphql tests — cover the schema generated from the shared
// annotation registry, including its parity with the REST surface.
//
// Every assertion is deterministic: anything derived from a map is
// sorted before it is compared, because Go map iteration order is
// random.

package graphql

import (
	"sort"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/swagger"
)

// testAPIBase is a deliberately unusual API prefix. PART 14 forbids
// assuming a version, so the tests prove the schema follows whatever
// prefix the caller supplies.
const testAPIBase = "/api/v9"

// newTestRegistry returns a registry holding the fixed server operations
// plus a small object surface with a path parameter and a request body.
func newTestRegistry(t *testing.T) *swagger.Registry {
	t.Helper()
	r := swagger.NewRegistry()
	if err := swagger.RegisterServerOperations(r); err != nil {
		t.Fatalf("RegisterServerOperations: %v", err)
	}
	if err := r.RegisterType(swagger.ObjectType{
		Name:        "Widget",
		Description: "A widget.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindString, Required: true, Description: "Identifier."},
			{Name: "size", Kind: swagger.KindInt, Description: "Size in units."},
			{Name: "created_at", Kind: swagger.KindTime, Description: "Creation time."},
			{Name: "labels", AdditionalProperties: true, ValueKind: swagger.KindString, Required: true},
		},
	}); err != nil {
		t.Fatalf("RegisterType: %v", err)
	}
	ops := []swagger.Operation{
		{
			ID:      "widget.get",
			Method:  "GET",
			Scope:   swagger.ScopeAPI,
			Path:    "/widget/{id}",
			Summary: "Fetch a widget",
			Tag:     "widget",
			Auth:    swagger.AuthNone,
			Params: []swagger.Param{
				{Name: "id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Identifier."},
				{Name: "owner_id", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Owning user."},
				{Name: "x_trace", In: swagger.ParamHeader, Kind: swagger.KindString, Description: "Trace header."},
			},
			ResponseKind: swagger.KindObject,
			ResponseType: "Widget",
		},
		{
			ID:           "widget.create",
			Method:       "POST",
			Scope:        swagger.ScopeAPI,
			Path:         "/widget",
			Summary:      "Create a widget",
			Tag:          "widget",
			Auth:         swagger.AuthNone,
			RequestType:  "Widget",
			ResponseKind: swagger.KindObject,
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

// newTestSchema builds the schema used across these tests.
func newTestSchema(t *testing.T) *Schema {
	t.Helper()
	s, err := BuildSchema(newTestRegistry(t), testAPIBase)
	if err != nil {
		t.Fatalf("BuildSchema: %v", err)
	}
	return s
}

func TestBuildSchemaMirrorsEveryOperation(t *testing.T) {
	reg := newTestRegistry(t)
	s, err := BuildSchema(reg, testAPIBase)
	if err != nil {
		t.Fatalf("BuildSchema: %v", err)
	}

	want := []string{SDLFieldName}
	for _, op := range reg.Operations() {
		if !op.IsGraphQLRead() {
			if _, ok := s.Lookup(OperationQuery, reg.GraphQLName(op.ID)); ok {
				t.Errorf("non-public read operation %q must not be exposed through GraphQL", op.ID)
			}
			continue
		}
		want = append(want, reg.GraphQLName(op.ID))
	}
	sort.Strings(want)

	got := s.FieldNames()
	if len(got) != len(want) {
		t.Fatalf("field names = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("field names = %v, want %v", got, want)
		}
	}
}

func TestBuildSchemaExposesOnlyPublicReads(t *testing.T) {
	reg := newTestRegistry(t)
	s, err := BuildSchema(reg, testAPIBase)
	if err != nil {
		t.Fatalf("BuildSchema: %v", err)
	}
	for _, op := range reg.Operations() {
		if !op.IsGraphQLRead() {
			if _, ok := s.Lookup(OperationQuery, reg.GraphQLName(op.ID)); ok {
				t.Errorf("non-public read operation %q must not be a GraphQL field", op.ID)
			}
			continue
		}
		field, ok := s.Lookup(OperationQuery, reg.GraphQLName(op.ID))
		if !ok {
			t.Fatalf("operation %q is missing from the query root", op.ID)
		}
		if field.OperationID != op.ID {
			t.Errorf("field %q mirrors %q, want %q", field.Name, field.OperationID, op.ID)
		}
		if field.Method != op.Method {
			t.Errorf("field %q method = %q, want %q", field.Name, field.Method, op.Method)
		}
		if want := op.FullPath(testAPIBase); field.Path != want {
			t.Errorf("field %q path = %q, want %q", field.Name, field.Path, want)
		}
	}
	if len(s.Mutations) != 0 {
		t.Errorf("GraphQL exposes %d mutation fields, want none", len(s.Mutations))
	}
}

func TestBuildSchemaArgumentsAndTypes(t *testing.T) {
	s := newTestSchema(t)

	get, ok := s.Lookup(OperationQuery, "widgetGet")
	if !ok {
		t.Fatal("widgetGet is missing from the query root")
	}
	if len(get.Args) != 2 || get.Args[0].Name != "id" || !get.Args[0].Required || get.Args[1].Name != "ownerId" || get.Args[1].WireName != "owner_id" || get.Args[1].Required {
		t.Fatalf("widgetGet args = %+v, want id and optional ownerId mapped from owner_id", get.Args)
	}
	if get.Type != "Widget!" {
		t.Errorf("widgetGet type = %q, want %q", get.Type, "Widget!")
	}
	widget, ok := s.Type("Widget")
	if !ok {
		t.Fatal("the schema is missing the Widget type")
	}
	createdAtFound := false
	for _, field := range widget.Fields {
		if field.Name == "createdAt" && field.WireName == "created_at" {
			createdAtFound = true
		}
	}
	if !createdAtFound {
		t.Errorf("Widget fields = %+v, want createdAt mapped from created_at", widget.Fields)
	}
	if _, ok := s.Lookup(OperationMutation, "widgetCreate"); ok {
		t.Error("widgetCreate must not be exposed as a mutation")
	}
	if _, ok := s.Type("Widget" + InputTypeSuffix); ok {
		t.Error("the schema exposes an input type for a write-only operation")
	}
}

func TestBuildSchemaRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		reg  *swagger.Registry
		base string
	}{
		{name: "no registry", reg: nil, base: testAPIBase},
		{name: "empty base path", reg: swagger.NewRegistry(), base: ""},
		{name: "relative base path", reg: swagger.NewRegistry(), base: "api"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildSchema(tc.reg, tc.base); err == nil {
				t.Fatal("BuildSchema() succeeded, want an error")
			}
		})
	}
}

func TestSchemaSDL(t *testing.T) {
	s := newTestSchema(t)
	sdl := s.SDL()
	for _, want := range []string{
		"schema {",
		"type Query {",
		"health: HealthStatus!",
		"type Widget {",
		"type WidgetLabelsEntry {",
		"labels: [WidgetLabelsEntry!]!",
		"key: String!",
		"value: String!",
		SDLFieldName + ": String!",
		"widgetGet(id: String!, ownerId: Int): Widget!",
	} {
		if !strings.Contains(sdl, want) {
			t.Errorf("the SDL is missing %q", want)
		}
	}
	if strings.Contains(sdl, "type Mutation") || strings.Contains(sdl, "widgetCreate") {
		t.Error("the SDL exposes a mutation")
	}
	if strings.Contains(sdl, "serverHealthz") {
		t.Error("the health endpoint must use the canonical health field")
	}
	if len(s.Scalars) != 0 {
		t.Errorf("typed server read schema has custom scalars %v", s.Scalars)
	}
	checks, ok := s.Type("HealthStatusChecksEntry")
	if !ok {
		t.Fatal("schema is missing health check entry type")
	}
	checkFields := make(map[string]string, len(checks.Fields))
	for _, field := range checks.Fields {
		checkFields[field.Name] = field.Type
	}
	if checkFields["name"] != "String!" || checkFields["status"] != "String!" || checkFields["message"] != "String" {
		t.Errorf("health check entry fields = %v, want name/status and optional message", checkFields)
	}
	stats, ok := s.Type("HealthStatusStatsEntry")
	if !ok {
		t.Fatal("schema is missing health stats entry type")
	}
	statFields := make(map[string]string, len(stats.Fields))
	for _, field := range stats.Fields {
		statFields[field.Name] = field.Type
	}
	if statFields["name"] != "String!" || statFields["value"] != "Float!" {
		t.Errorf("health stat entry fields = %v, want name String! and value Float!", statFields)
	}
	if sdl != s.SDL() {
		t.Error("rendering the same schema twice produced different SDL")
	}
}

func TestSchemaCollectionsAreSorted(t *testing.T) {
	s := newTestSchema(t)

	queries := make([]string, 0, len(s.Queries))
	for _, f := range s.Queries {
		queries = append(queries, f.Name)
	}
	if !sort.StringsAreSorted(queries) {
		t.Errorf("queries are not sorted: %v", queries)
	}

	mutations := make([]string, 0, len(s.Mutations))
	for _, f := range s.Mutations {
		mutations = append(mutations, f.Name)
	}
	if !sort.StringsAreSorted(mutations) {
		t.Errorf("mutations are not sorted: %v", mutations)
	}

	types := make([]string, 0, len(s.Types))
	for _, tp := range s.Types {
		types = append(types, tp.Name)
	}
	if !sort.StringsAreSorted(types) {
		t.Errorf("types are not sorted: %v", types)
	}
}
