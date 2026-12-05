// Package graphql tests — cover the query parser, the resolver set, and
// the executor.

package graphql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/apierror"
)

// testWidget is the value the test resolvers return. Its unexported
// meaning is simple: the executor must narrow it down to the selected
// fields, so the secret field must never reach the response unless it
// was selected.
type testWidget struct {
	ID        string            `json:"id"`
	Size      int               `json:"size"`
	CreatedAt string            `json:"created_at"`
	Labels    map[string]string `json:"labels"`
	Secret    string            `json:"secret"`
}

// newTestResolvers returns a resolver set answering the widget fields of
// the test schema.
func newTestResolvers(t *testing.T) *Resolvers {
	t.Helper()
	res := NewResolvers()
	if err := res.Register("widgetGet", func(_ context.Context, args map[string]any) (any, error) {
		id, _ := args["id"].(string)
		return testWidget{ID: id, Size: 3, CreatedAt: "2026-01-02T03:04:05Z", Labels: map[string]string{"zeta": "last", "alpha": "first"}, Secret: "hidden"}, nil
	}); err != nil {
		t.Fatalf("Register widgetGet: %v", err)
	}
	return res
}

func TestExecuteMapsAdditionalPropertiesToSortedEntries(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)
	resp := Execute(context.Background(), s, res, Request{Query: `{ widgetGet(id: "w-1") { labels { key value } } }`})
	if len(resp.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", resp.Errors)
	}
	widget, ok := resp.Data["widgetGet"].(map[string]any)
	if !ok {
		t.Fatalf("data[widgetGet] = %#v, want an object", resp.Data["widgetGet"])
	}
	entries, ok := widget["labels"].([]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("labels = %#v, want two entries", widget["labels"])
	}
	want := []map[string]any{
		{"key": "alpha", "value": "first"},
		{"key": "zeta", "value": "last"},
	}
	for i := range want {
		got, ok := entries[i].(map[string]any)
		if !ok || got["key"] != want[i]["key"] || got["value"] != want[i]["value"] {
			t.Errorf("labels[%d] = %#v, want %#v", i, entries[i], want[i])
		}
	}
}

func TestExecuteProjectsHealthChecksAndStatsInCanonicalOrder(t *testing.T) {
	s := newTestSchema(t)
	res := NewResolvers()
	if err := res.Register("health", func(context.Context, map[string]any) (any, error) {
		return map[string]any{
			"status": "degraded",
			"checks": map[string]any{"zones": "ok", "cache": "error"},
			"stats":  map[string]any{"requests_total": int64(12), "cache_hit_ratio": 0.75},
		}, nil
	}); err != nil {
		t.Fatalf("register health resolver: %v", err)
	}
	resp := Execute(context.Background(), s, res, Request{Query: `{ health { status checks { name status message } stats { name value } } }`})
	if len(resp.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", resp.Errors)
	}
	health, ok := resp.Data["health"].(map[string]any)
	if !ok {
		t.Fatalf("data[health] = %#v, want an object", resp.Data["health"])
	}
	checks, ok := health["checks"].([]any)
	if !ok || len(checks) != 2 {
		t.Fatalf("checks = %#v, want two entries", health["checks"])
	}
	firstCheck, ok := checks[0].(map[string]any)
	if !ok || firstCheck["name"] != "cache" || firstCheck["status"] != "error" || firstCheck["message"] != nil {
		t.Errorf("first check = %#v, want sorted cache entry with no message detail", checks[0])
	}
	stats, ok := health["stats"].([]any)
	if !ok || len(stats) != 2 {
		t.Fatalf("stats = %#v, want two entries", health["stats"])
	}
	firstStat, ok := stats[0].(map[string]any)
	if !ok || firstStat["name"] != "requests_total" || firstStat["value"] != float64(12) {
		t.Errorf("first stat = %#v, want requests_total before project counters", stats[0])
	}
}

func TestParseQuery(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantErr bool
	}{
		{name: "shorthand", src: `{ widgetGet(id: "a") { id } }`},
		{name: "named query with variables", src: `query One($id: String!) { widgetGet(id: $id) { id } }`},
		{name: "mutation", src: `mutation { widgetCreate(input: {id: "a"}) { id } }`},
		{name: "empty document", src: "   ", wantErr: true},
		{name: "subscription", src: `subscription { widgetGet { id } }`, wantErr: true},
		{name: "fragment", src: `fragment F on Widget { id }`, wantErr: true},
		{name: "unterminated selection set", src: `{ widgetGet(id: "a") { id }`, wantErr: true},
		{name: "unterminated string", src: `{ widgetGet(id: "a) { id } }`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseQuery(tc.src)
			if tc.wantErr && err == nil {
				t.Fatal("ParseQuery() succeeded, want an error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ParseQuery() = %v, want success", err)
			}
		})
	}
}

func TestParseQuerySelectionDetail(t *testing.T) {
	doc, err := ParseQuery(`query One($id: String!) { alias: widgetGet(id: $id) { id size } }`)
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	op, err := doc.Operation("One")
	if err != nil {
		t.Fatalf("Operation: %v", err)
	}
	if op.Type != OperationQuery {
		t.Errorf("operation type = %q, want %q", op.Type, OperationQuery)
	}
	if len(op.Vars) != 1 || op.Vars[0].Name != "id" {
		t.Fatalf("variable definitions = %+v, want a single id", op.Vars)
	}
	if len(op.Selections) != 1 {
		t.Fatalf("selections = %+v, want one", op.Selections)
	}
	sel := op.Selections[0]
	if sel.Name != "widgetGet" || sel.Key() != "alias" {
		t.Errorf("selection = %q with key %q, want widgetGet with key alias", sel.Name, sel.Key())
	}
	if len(sel.Selections) != 2 {
		t.Errorf("subfields = %+v, want two", sel.Selections)
	}
}

func TestExecuteNarrowsToSelectedFields(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)

	resp := Execute(context.Background(), s, res, Request{Query: `{ widgetGet(id: "w-1") { id } }`})
	if len(resp.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", resp.Errors)
	}
	widget, ok := resp.Data["widgetGet"].(map[string]any)
	if !ok {
		t.Fatalf("data[widgetGet] = %#v, want an object", resp.Data["widgetGet"])
	}
	if widget["id"] != "w-1" {
		t.Errorf("id = %#v, want %q", widget["id"], "w-1")
	}
	if _, leaked := widget["secret"]; leaked {
		t.Error("an unselected field reached the response")
	}
	if len(widget) != 1 {
		t.Errorf("selected object = %#v, want only the id field", widget)
	}
}

func TestExecuteMapsLowerCamelFieldsToWireNames(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)
	resp := Execute(context.Background(), s, res, Request{Query: `{ widgetGet(id: "w-1") { createdAt } }`})
	if len(resp.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", resp.Errors)
	}
	widget, ok := resp.Data["widgetGet"].(map[string]any)
	if !ok {
		t.Fatalf("data[widgetGet] = %#v, want an object", resp.Data["widgetGet"])
	}
	if widget["createdAt"] != "2026-01-02T03:04:05Z" {
		t.Errorf("createdAt = %#v, want the created_at wire value", widget["createdAt"])
	}
}

func TestExecuteIncludesRESTErrorCodeAndStatus(t *testing.T) {
	s := newTestSchema(t)
	res := NewResolvers()
	if err := res.Register("health", func(context.Context, map[string]any) (any, error) {
		return nil, apierror.New(apierror.CodeNotFound)
	}); err != nil {
		t.Fatalf("register resolver: %v", err)
	}
	resp := Execute(context.Background(), s, res, Request{Query: `{ health { status } }`})
	if len(resp.Errors) != 1 {
		t.Fatalf("errors = %+v, want one REST error", resp.Errors)
	}
	if resp.Data["health"] != nil {
		t.Errorf("data[health] = %#v, want null", resp.Data["health"])
	}
	if got := resp.Errors[0].Extensions["code"]; got != apierror.CodeNotFound {
		t.Errorf("error code extension = %#v, want %q", got, apierror.CodeNotFound)
	}
	if got := resp.Errors[0].Extensions["status"]; got != 404 {
		t.Errorf("error status extension = %#v, want 404", got)
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal GraphQL response: %v", err)
	}
	if !strings.Contains(string(encoded), `"extensions":{"code":"NOT_FOUND","status":404}`) {
		t.Errorf("GraphQL error JSON lacks REST extensions: %s", encoded)
	}
}

func TestExecuteWithVariablesAndAlias(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)

	resp := Execute(context.Background(), s, res, Request{
		Query:     `query One($id: String!) { first: widgetGet(id: $id) { id size } }`,
		Variables: map[string]any{"id": "w-2"},
	})
	if len(resp.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", resp.Errors)
	}
	widget, ok := resp.Data["first"].(map[string]any)
	if !ok {
		t.Fatalf("data[first] = %#v, want an object", resp.Data["first"])
	}
	if widget["id"] != "w-2" {
		t.Errorf("id = %#v, want %q", widget["id"], "w-2")
	}
	if _, ok := widget["size"]; !ok {
		t.Error("the selected size field is missing from the response")
	}
}

func TestExecuteReportsFieldErrors(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)

	cases := []struct {
		name  string
		req   Request
		field string
	}{
		{
			name:  "unknown field",
			req:   Request{Query: `{ nosuchField }`},
			field: "nosuchField",
		},
		{
			name:  "missing required argument",
			req:   Request{Query: `{ widgetGet { id } }`},
			field: "widgetGet",
		},
		{
			name:  "unknown argument",
			req:   Request{Query: `{ widgetGet(id: "a", colour: "red") { id } }`},
			field: "widgetGet",
		},
		{
			name:  "field with no resolver",
			req:   Request{Query: `{ serverHealthz { status } }`},
			field: "serverHealthz",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := Execute(context.Background(), s, res, tc.req)
			if len(resp.Errors) == 0 {
				t.Fatalf("errors = none, want one for %q", tc.field)
			}
			if len(resp.Errors[0].Path) != 1 || resp.Errors[0].Path[0] != tc.field {
				t.Errorf("error path = %v, want [%s]", resp.Errors[0].Path, tc.field)
			}
			if value, ok := resp.Data[tc.field]; !ok || value != nil {
				t.Errorf("data[%s] = %#v, want an explicit null", tc.field, value)
			}
		})
	}
}

func TestExecuteRejectsMalformedQuery(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)

	resp := Execute(context.Background(), s, res, Request{Query: `{ widgetGet(id: "a"`})
	if len(resp.Errors) == 0 {
		t.Fatal("errors = none, want a parse failure")
	}
	if len(resp.Data) != 0 {
		t.Errorf("data = %#v, want none on a parse failure", resp.Data)
	}
}

func TestExecuteServesSDL(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)

	resp := Execute(context.Background(), s, res, Request{Query: "{ " + SDLFieldName + " }"})
	if len(resp.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", resp.Errors)
	}
	sdl, ok := resp.Data[SDLFieldName].(string)
	if !ok {
		t.Fatalf("data[%s] = %#v, want a string", SDLFieldName, resp.Data[SDLFieldName])
	}
	if !strings.Contains(sdl, "type Query {") {
		t.Error("the returned SDL does not describe a query root")
	}
}

func TestResolversRegistration(t *testing.T) {
	res := NewResolvers()
	fn := func(_ context.Context, _ map[string]any) (any, error) { return nil, nil }

	if err := res.Register("", fn); err == nil {
		t.Error("an empty field name was accepted")
	}
	if err := res.Register("widgetGet", nil); err == nil {
		t.Error("a nil resolver was accepted")
	}
	if err := res.Register("widgetGet", fn); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := res.Register("widgetGet", fn); err == nil {
		t.Error("a duplicate field name was accepted")
	}
	if _, ok := res.Lookup("widgetGet"); !ok {
		t.Error("the registered resolver cannot be looked up")
	}
	if _, ok := res.Lookup("widgetCreate"); ok {
		t.Error("a write operation was registered as a GraphQL resolver")
	}
	if names := res.Names(); len(names) != 1 || names[0] != "widgetGet" {
		t.Errorf("Names() = %v, want [widgetGet]", names)
	}
}

func TestResolversMissingIsSortedAndSkipsSDL(t *testing.T) {
	s := newTestSchema(t)
	res := newTestResolvers(t)

	missing := res.Missing(s)
	if len(missing) == 0 {
		t.Fatal("Missing() = none, want the unimplemented server fields")
	}
	for i := 1; i < len(missing); i++ {
		if missing[i-1] >= missing[i] {
			t.Fatalf("Missing() is not sorted: %v", missing)
		}
	}
	for _, name := range missing {
		if name == SDLFieldName {
			t.Errorf("Missing() lists the built-in %q field", SDLFieldName)
		}
		if name == "widgetGet" {
			t.Errorf("Missing() lists %q, which has a resolver", name)
		}
	}
}
