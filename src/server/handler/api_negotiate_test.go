package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/swagger"
)

func TestAPINegotiationSelectsTextAndHonorsExplicitJSON(t *testing.T) {
	ts := newTestServer(t)
	for _, test := range []struct {
		name      string
		path      string
		accept    string
		userAgent string
		content   string
		status    int
	}{
		{name: "accept text", path: ts.base + "/server/about", accept: "text/plain", content: "text/plain", status: http.StatusOK},
		{name: "txt suffix", path: ts.base + "/server/about.txt", accept: "application/json", content: "text/plain", status: http.StatusOK},
		{name: "http tool", path: ts.base + "/server/about", userAgent: "curl/8.7.1", content: "text/plain", status: http.StatusOK},
		{name: "explicit json wins", path: ts.base + "/server/about", accept: "application/json", userAgent: "curl/8.7.1", content: "application/json", status: http.StatusOK},
		{name: "text not found", path: ts.base + "/unknown.txt", status: http.StatusNotFound, content: "text/plain"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			if test.accept != "" {
				request.Header.Set("Accept", test.accept)
			}
			if test.userAgent != "" {
				request.Header.Set("User-Agent", test.userAgent)
			}
			response := httptest.NewRecorder()
			ts.mux.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, test.content) {
				t.Fatalf("Content-Type = %q, want prefix %q", got, test.content)
			}
			if test.content == "text/plain" && !strings.HasPrefix(response.Body.String(), "OK: Retrieved successfully\n") {
				if test.status == http.StatusNotFound {
					if !strings.HasPrefix(response.Body.String(), "ERROR: NOT_FOUND:") {
						t.Fatalf("text error = %q", response.Body.String())
					}
				} else {
					t.Fatalf("text response = %q", response.Body.String())
				}
			}
			if test.content == "application/json" && !strings.Contains(response.Body.String(), `"ok": true`) {
				t.Fatalf("JSON response = %q", response.Body.String())
			}
		})
	}
}

func TestAPITextSerializerUsesSchemaOrderAndDottedObjects(t *testing.T) {
	body := []byte(`{"ok":true,"data":{"enabled":true,"url":"https://redxt.test/api/v1/server/mcp","aliases":["/api/mcp"],"auth":{"scheme":"Bearer"},"tools":[],"project":"guide"}}`)
	got := string(serializeAPIText(swagger.Operation{Method: http.MethodGet, ResponseType: "MCPHelp"}, true, http.StatusOK, body))
	want := "OK: Retrieved successfully\nenabled: true\nurl: https://redxt.test/api/v1/server/mcp\naliases: /api/mcp\nauth.scheme: Bearer\ntools: \nproject: guide\n"
	if got != want {
		t.Fatalf("text output = %q, want %q", got, want)
	}
}

func TestAPITextSerializerHandlesListsAndErrors(t *testing.T) {
	list := []byte(`{"ok":true,"data":["one","two"]}`)
	if got, want := string(serializeAPIText(swagger.Operation{Method: http.MethodGet}, true, http.StatusOK, list)), "OK: 2 items found\none\ntwo\n"; got != want {
		t.Fatalf("scalar list = %q, want %q", got, want)
	}
	errorBody := []byte(`{"ok":false,"error":"NOT_FOUND","message":"Resource not found"}`)
	if got, want := string(serializeAPIText(swagger.Operation{}, true, http.StatusNotFound, errorBody)), "ERROR: NOT_FOUND: Resource not found\n"; got != want {
		t.Fatalf("error text = %q, want %q", got, want)
	}
}

func TestAPIPathMatchesRouteParameters(t *testing.T) {
	if !apiPathMatches("/api/v1/users/{username}", "/api/v1/users/ada") {
		t.Fatal("parameterized route did not match")
	}
	if apiPathMatches("/api/v1/users/{username}", "/api/v1/users") {
		t.Fatal("route matched without its parameter")
	}
}
