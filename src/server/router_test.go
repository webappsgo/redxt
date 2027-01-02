package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/health"
)

func TestRouterRootLevelEndpoints(t *testing.T) {
	o := testOptions(t)
	o.Config.Server.Users.Enabled = true
	o.Config.Server.Orgs.Enabled = true
	o.Routes = Routes{
		Index:             stubHandler("landing"),
		SwaggerUI:         stubHandler("swagger-ui"),
		SwaggerSpec:       stubHandler("swagger-spec"),
		GraphQLUI:         stubHandler("graphql-ui"),
		GraphQLAPI:        stubHandler("graphql-api"),
		Metrics:           stubHandler("metrics"),
		CLIBinaries:       stubHandler("cli-binary"),
		AgentBinaries:     stubHandler("agent-binary"),
		UserAgentBinaries: stubHandler("user-agent-binary"),
		OrgAgentBinaries:  stubHandler("org-agent-binary"),
		UsersAPI:          stubHandler("users-api"),
		AgentInstaller:    stubHandler("agent-installer"),
		AuthCheck:         stubHandler("auth-check"),
		Admin:             stubHandler("admin"),
		AdminAPI:          stubHandler("admin-api"),
		SecurityWeb:       stubHandler("security-web"),
	}

	tests := []struct {
		name   string
		method string
		target string
		want   string
	}{
		{"swagger ui", http.MethodGet, "/server/docs/swagger", "swagger-ui"},
		{"public landing page", http.MethodGet, "/", "landing"},
		{"graphql ui", http.MethodGet, "/server/docs/graphql", "graphql-ui"},
		{"swagger spec alias", http.MethodGet, "/api/swagger", "swagger-spec"},
		{"swagger spec versioned", http.MethodGet, "/api/v1/server/swagger", "swagger-spec"},
		{"graphql alias", http.MethodPost, "/api/graphql", "graphql-api"},
		{"graphql GET alias", http.MethodGet, "/api/graphql", "graphql-api"},
		{"graphql HEAD alias", http.MethodHead, "/api/graphql", "graphql-api"},
		{"graphql versioned", http.MethodPost, "/api/v1/server/graphql", "graphql-api"},
		{"graphql GET versioned", http.MethodGet, "/api/v1/server/graphql", "graphql-api"},
		{"graphql HEAD versioned", http.MethodHead, "/api/v1/server/graphql", "graphql-api"},
		{"CLI binary versioned", http.MethodGet, "/api/v1/cli/binaries/redxt-cli-linux-amd64", "cli-binary"},
		{"agent binary versioned", http.MethodGet, "/api/v1/agent/binaries/redxt-agent-linux-amd64", "agent-binary"},
		{"user agent binary versioned", http.MethodGet, "/api/v1/users/agents/agent/binaries/redxt-agent-linux-amd64", "user-agent-binary"},
		{"org agent binary versioned", http.MethodGet, "/api/v1/orgs/acme/agents/agent/binaries/redxt-agent-linux-amd64", "org-agent-binary"},
		{"agent installer", http.MethodGet, "/install-agent", "agent-installer"},
		{"machine token check", http.MethodGet, "/api/v1/server/auth/check", "auth-check"},
		{"metrics frontend", http.MethodGet, "/server/metrics", "metrics"},
		{"metrics per service", http.MethodGet, "/server/metrics/loki", "metrics"},
		{"metrics root alias", http.MethodGet, "/metrics", "metrics"},
		{"metrics api alias", http.MethodGet, "/api/metrics", "metrics"},
		{"metrics versioned", http.MethodGet, "/api/v1/server/metrics", "metrics"},
		{"public contact", http.MethodGet, "/server/contact", "security-web"},
		{"admin panel", http.MethodGet, "/server/administration", "admin"},
		{"admin panel page", http.MethodGet, "/server/administration/users", "admin"},
		{"admin api", http.MethodGet, "/api/v1/server/administration/users", "admin-api"},
		{"public contact", http.MethodGet, "/server/contact", "security-web"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, o, tt.method, tt.target, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s status = %d, want %d", tt.method, tt.target, rec.Code, http.StatusOK)
			}
			if got := rec.Body.String(); got != tt.want {
				t.Errorf("%s %s body = %q, want %q", tt.method, tt.target, got, tt.want)
			}
		})
	}
}

func TestEveryRootRouteUsesASupportedRequestClass(t *testing.T) {
	o := testOptions(t)
	registry := NewRouteRegistry(nil, nil)
	o.Routes.RouteRegistry = registry
	_ = NewRouter(o)
	if routes := registry.Routes(); len(routes) == 0 {
		t.Fatal("root router registered no routes")
	} else {
		for _, route := range routes {
			class := route.Class
			if class == "" {
				class = "standard"
			}
			switch class {
			case "standard", "upload", "download", "stream", "job":
			default:
				t.Errorf("route %s %s has unsupported request class %q", route.Method, route.Path, route.Class)
			}
		}
	}
}

func TestRouterMountsLLMSDiscoveryAliases(t *testing.T) {
	o := testOptions(t)
	for _, path := range []string{"/.well-known/llms.txt", "/llms.txt"} {
		response := do(t, o, http.MethodGet, path, nil)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "# redxt") {
			t.Errorf("GET %s = %d %q", path, response.Code, response.Body.String())
		}
		head := do(t, o, http.MethodHead, path, nil)
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Errorf("HEAD %s = %d with body length %d", path, head.Code, head.Body.Len())
		}
		post := do(t, o, http.MethodPost, path, nil)
		if post.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", path, post.Code)
		}
	}
}

func TestRouterMountsComponentGalleryOnlyInDebugMode(t *testing.T) {
	for _, test := range []struct {
		name  string
		debug bool
		want  int
	}{
		{name: "debug disabled", want: http.StatusNotFound},
		{name: "debug enabled", debug: true, want: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := testOptions(t)
			opts.Debug = test.debug
			opts.Routes.DebugComponents = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			response := httptest.NewRecorder()
			NewRouter(opts).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/components", nil))
			if response.Code != test.want {
				t.Fatalf("GET /debug/components returned %d, want %d", response.Code, test.want)
			}
		})
	}
}

func TestVersionedAPIRootMatchesAutodiscover(t *testing.T) {
	o := testOptions(t)

	root := do(t, o, http.MethodGet, "/api/v1", nil)
	if root.Code != http.StatusOK {
		t.Fatalf("GET /api/v1 status = %d, want %d: %s", root.Code, http.StatusOK, root.Body.String())
	}
	autodiscover := do(t, o, http.MethodGet, "/api/autodiscover", nil)
	if autodiscover.Code != http.StatusOK {
		t.Fatalf("GET /api/autodiscover status = %d, want %d: %s", autodiscover.Code, http.StatusOK, autodiscover.Body.String())
	}
	if got, want := root.Body.String(), autodiscover.Body.String(); got != want {
		t.Fatalf("versioned API root response differs from autodiscovery:\nroot: %s\nautodiscover: %s", got, want)
	}
}

func TestRootOfflineCacheUsesPreferenceVariants(t *testing.T) {
	o := testOptions(t)
	o.Config.Server.I18n.Enabled = true
	mux := NewRouter(o)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	public := httptest.NewRecorder()
	mux.ServeHTTP(public, request)
	if got := public.Header().Get("X-Offline-Cache"); got != "public" {
		t.Fatalf("default-language page marker = %q, want public", got)
	}
	if got := public.Header().Get("X-Offline-Variant"); got != "dark.en.e0p0a0c0" {
		t.Fatalf("default-language variant = %q", got)
	}
	if got := public.Header().Values("Vary"); len(got) != 2 || got[0] != "Cookie" || got[1] != "Accept-Language" {
		t.Fatalf("Vary = %v, want Cookie and Accept-Language", got)
	}
	if !strings.Contains(public.Body.String(), `name="offline-variant" content="dark.en.e0p0a0c0"`) {
		t.Fatal("HTML omitted the offline variant meta")
	}

	localized := httptest.NewRequest(http.MethodGet, "/", nil)
	localized.Header.Set("Accept", "text/html")
	localized.AddCookie(&http.Cookie{Name: o.Config.Server.I18n.CookieName, Value: "ja"})
	localizedVariant := httptest.NewRecorder()
	mux.ServeHTTP(localizedVariant, localized)
	if got := localizedVariant.Header().Get("X-Offline-Variant"); got != "dark.ja.e0p0a0c0" {
		t.Fatalf("localized page variant = %q", got)
	}
}

func TestRouterUsesPublicVirtualHostFallback(t *testing.T) {
	o := testOptions(t)
	called := false
	o.Routes.PublicHost = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Host != "cve.example.test" {
			return false
		}
		called = true
		w.WriteHeader(http.StatusAccepted)
		return true
	}
	mux := NewRouter(o)
	request := httptest.NewRequest(http.MethodGet, "/search", nil)
	request.Host = "cve.example.test"
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if !called || response.Code != http.StatusAccepted {
		t.Fatalf("virtual host fallback called=%t status=%d", called, response.Code)
	}
}

func TestRouterAliasesAreNotRedirects(t *testing.T) {
	o := testOptions(t)
	o.Routes = Routes{
		SwaggerSpec: stubHandler("swagger-spec"),
		GraphQLAPI:  stubHandler("graphql-api"),
	}

	// AI.md PART 14 forbids implementing an unversioned alias as a
	// redirect to the versioned path; both must answer directly.
	tests := []struct {
		name   string
		method string
		target string
	}{
		{"swagger", http.MethodGet, "/api/swagger"},
		{"graphql", http.MethodPost, "/api/graphql"},
		{"graphql GET", http.MethodGet, "/api/graphql"},
		{"healthz", http.MethodGet, "/api/healthz"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, o, tt.method, tt.target, nil)
			if rec.Code >= 300 && rec.Code < 400 {
				t.Fatalf("%s returned redirect status %d", tt.target, rec.Code)
			}
			if location := rec.Header().Get("Location"); location != "" {
				t.Errorf("%s set Location = %q, want no redirect", tt.target, location)
			}
		})
	}
}

func TestRouterUnwiredSurfacesAreNotMounted(t *testing.T) {
	// A PART that is not wired in yet must not answer with an empty
	// success; the route simply does not exist.
	o := testOptions(t)
	o.Config.Server.Users.Enabled = false
	o.Config.Server.Orgs.Enabled = false
	o.Routes.UsersAPI = stubHandler("users-api")
	o.Routes.OrgAgentBinaries = stubHandler("org-agent-binary")

	targets := []string{
		"/server/docs/swagger",
		"/server/docs/graphql",
		"/api/swagger",
		"/metrics",
		"/server/administration",
		"/api/v1/orgs/acme/agents/agent/binaries/redxt-agent-linux-amd64",
	}

	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			rec := do(t, o, http.MethodGet, target, nil)
			if rec.Code != http.StatusNotFound {
				t.Errorf("GET %s status = %d, want %d", target, rec.Code, http.StatusNotFound)
			}
		})
	}
}

func TestRouterDoesNotMountDisabledMetricsService(t *testing.T) {
	o := testOptions(t)
	o.Config.Metrics.Enabled = false
	o.Routes.Metrics = stubHandler("metrics")
	for _, path := range []string{"/server/metrics", "/api/metrics", "/metrics"} {
		response := do(t, o, http.MethodGet, path, nil)
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", path, response.Code)
		}
	}
}

func TestRouterRootHealthzAlias(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		want    int
	}{
		{"disabled by default", false, http.StatusNotFound},
		{"enabled by config", true, http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := testOptions(t)
			o.Config.Server.Healthz.Root.Enabled = tt.enabled

			rec := do(t, o, http.MethodGet, "/healthz", nil)
			if rec.Code != tt.want {
				t.Errorf("GET /healthz status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestRouterHealthNegotiation(t *testing.T) {
	o := testOptions(t)

	tests := []struct {
		name        string
		target      string
		headers     map[string]string
		wantType    string
		wantContain string
	}{
		{
			name:        "frontend defaults to html",
			target:      "/server/healthz",
			headers:     map[string]string{"User-Agent": "Mozilla/5.0"},
			wantType:    "text/html; charset=utf-8",
			wantContain: `class="data-table"`,
		},
		{
			name:        "frontend honors accept json",
			target:      "/server/healthz",
			headers:     map[string]string{"Accept": "application/json"},
			wantType:    "application/json; charset=utf-8",
			wantContain: `"status"`,
		},
		{
			name:        "frontend honors accept text",
			target:      "/server/healthz",
			headers:     map[string]string{"Accept": "text/plain"},
			wantType:    "text/plain; charset=utf-8",
			wantContain: "Uptime",
		},
		{
			name:        "api defaults to json",
			target:      "/api/healthz",
			headers:     map[string]string{"User-Agent": "Mozilla/5.0"},
			wantType:    "application/json; charset=utf-8",
			wantContain: `"status"`,
		},
		{
			name:        "unversioned api text suffix",
			target:      "/api/healthz.txt",
			wantType:    "text/plain; charset=utf-8",
			wantContain: "project.name:",
		},
		{
			name:        "versioned api text suffix",
			target:      "/api/v1/server/healthz.txt",
			wantType:    "text/plain; charset=utf-8",
			wantContain: "project.name:",
		},
		{
			name:        "our cli always gets json",
			target:      "/server/healthz",
			headers:     map[string]string{"User-Agent": "redxt-cli/1.0.0"},
			wantType:    "application/json; charset=utf-8",
			wantContain: `"status"`,
		},
		{
			name:        "curl gets text from an api route",
			target:      "/api/v1/server/healthz",
			headers:     map[string]string{"User-Agent": "curl/8.5.0"},
			wantType:    "text/plain; charset=utf-8",
			wantContain: "project.name:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, o, http.MethodGet, tt.target, tt.headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			if got := rec.Header().Get("Content-Type"); got != tt.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tt.wantType)
			}
			if !strings.Contains(rec.Body.String(), tt.wantContain) {
				t.Errorf("body does not contain %q:\n%s", tt.wantContain, rec.Body.String())
			}
		})
	}
}

func TestRouterHealthAliasesPreserveSnapshotAcrossFormats(t *testing.T) {
	o := testOptions(t)
	o.Config.Server.Healthz.Root.Enabled = true
	timestamp := time.Date(2026, 12, 6, 15, 4, 5, 0, time.UTC)
	o.HealthProbe = StaticHealthProbe(HealthSnapshot{
		Timestamp: timestamp,
		Uptime:    "2h 16m",
		Checks:    okChecks(),
		Cluster:   health.ClusterInfo{Enabled: false},
		Stats:     health.StatsInfo{RequestsTotal: 41, Requests24h: 12},
	})

	jsonRoutes := []string{"/server/healthz", "/healthz", "/api/healthz", "/api/v1/server/healthz"}
	var want health.Response
	for index, target := range jsonRoutes {
		rec := do(t, o, http.MethodGet, target, map[string]string{"Accept": "application/json"})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want %d: %s", target, rec.Code, http.StatusOK, rec.Body.String())
		}
		var got health.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode %s health response: %v", target, err)
		}
		if index == 0 {
			want = got
			if got.Uptime != "2h 16m" {
				t.Errorf("machine health uptime = %q, want compact value %q", got.Uptime, "2h 16m")
			}
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("GET %s returned a different health snapshot:\n got: %#v\nwant: %#v", target, got, want)
		}
	}

	for _, test := range []struct {
		target string
		want   []string
		omit   string
	}{
		{target: "/server/healthz", want: []string{"Uptime", "2 hours 16 minutes", "41"}, omit: "project.name:"},
		{target: "/healthz", want: []string{"Uptime", "2 hours 16 minutes", "41"}, omit: "project.name:"},
		{target: "/api/healthz.txt", want: []string{"project.name:", "uptime: 2h 16m", "requests_total: 41"}},
		{target: "/api/v1/server/healthz.txt", want: []string{"project.name:", "uptime: 2h 16m", "requests_total: 41"}},
		{target: "/api/v1/server/healthz", want: []string{"project.name:", "uptime: 2h 16m", "requests_total: 41"}},
	} {
		rec := do(t, o, http.MethodGet, test.target, map[string]string{"Accept": "text/plain"})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want %d: %s", test.target, rec.Code, http.StatusOK, rec.Body.String())
		}
		body := rec.Body.String()
		for _, fragment := range test.want {
			if !strings.Contains(body, fragment) {
				t.Errorf("GET %s response lacks %q:\n%s", test.target, fragment, body)
			}
		}
		if test.omit != "" && strings.Contains(body, test.omit) {
			t.Errorf("GET %s response contains API-only layout %q:\n%s", test.target, test.omit, body)
		}
	}

	var canonicalHTML string
	for index, target := range []string{"/server/healthz", "/healthz"} {
		rec := do(t, o, http.MethodGet, target, map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("GET %s HTML response = status %d, content type %q", target, rec.Code, rec.Header().Get("Content-Type"))
		}
		body := rec.Body.String()
		for _, fragment := range []string{o.Config.Server.ApplicationName, `class="health-header"`, `aria-labelledby="health-checks"`, `aria-labelledby="health-stats"`} {
			if !strings.Contains(body, fragment) {
				t.Errorf("GET %s HTML response lacks %q", target, fragment)
			}
		}
		if strings.Contains(body, "project.name:") {
			t.Errorf("GET %s HTML response contains API text layout", target)
		}
		if index == 0 {
			canonicalHTML = body
		} else {
			canonicalized := strings.Replace(body, `data-health-refresh href="/healthz"`, `data-health-refresh href="/server/healthz"`, 1)
			if canonicalized != canonicalHTML {
				t.Errorf("GET %s HTML response differs beyond its route-local refresh link", target)
			}
		}
	}
}

func TestRouterHealthJSONIsIndentedAndNewlineTerminated(t *testing.T) {
	o := testOptions(t)

	rec := do(t, o, http.MethodGet, "/api/healthz", map[string]string{"Accept": "application/json"})
	body := rec.Body.String()

	if !strings.HasSuffix(body, "\n") {
		t.Error("JSON body does not end in a newline")
	}
	if !strings.Contains(body, "\n  \"") {
		t.Error("JSON body is not indented with two spaces")
	}

	var doc health.Response
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if doc.Status != health.StatusHealthy {
		t.Errorf("status = %q, want %q", doc.Status, health.StatusHealthy)
	}
}

func TestRouterUnhealthyStatusCode(t *testing.T) {
	o := testOptions(t)
	o.HealthProbe = StaticHealthProbe(HealthSnapshot{
		Checks: health.ChecksInfo{
			Database:    health.CheckError,
			Cache:       health.CheckOK,
			Disk:        health.CheckOK,
			Scheduler:   health.CheckOK,
			DNSListener: health.CheckOK,
			Zones:       health.CheckOK,
		},
	})

	rec := do(t, o, http.MethodGet, "/api/healthz", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestRouterNotFoundUsesTheRequestedFormat(t *testing.T) {
	o := testOptions(t)

	tests := []struct {
		name     string
		target   string
		headers  map[string]string
		wantType string
	}{
		{"api route answers json", "/api/v1/nope", map[string]string{"Accept": "application/json"}, "application/json; charset=utf-8"},
		{"frontend answers html", "/nope", map[string]string{"User-Agent": "Mozilla/5.0"}, "text/html; charset=utf-8"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, o, http.MethodGet, tt.target, tt.headers)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
			}
			if got := rec.Header().Get("Content-Type"); got != tt.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tt.wantType)
			}
		})
	}
}

func TestRouterHonorsConfiguredSegments(t *testing.T) {
	o := testOptions(t)
	o.Config.Server.APIVersion = "v2"
	o.Config.Server.AdminPath = "control-room"
	o.Routes = Routes{
		SwaggerSpec: stubHandler("swagger-spec"),
		Admin:       stubHandler("admin"),
	}

	tests := []struct {
		name   string
		target string
		want   int
	}{
		{"configured api version", "/api/v2/server/swagger", http.StatusOK},
		{"old api version is gone", "/api/v1/server/swagger", http.StatusNotFound},
		{"configured admin path", "/server/control-room", http.StatusOK},
		{"default admin path is gone", "/server/administration", http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, o, http.MethodGet, tt.target, nil)
			if rec.Code != tt.want {
				t.Errorf("GET %s status = %d, want %d", tt.target, rec.Code, tt.want)
			}
		})
	}
}

func TestRouterReusesAdminSurfacesAfterConfigReload(t *testing.T) {
	o := testOptions(t)
	o.Routes = Routes{Admin: stubHandler("admin"), AdminAPI: stubHandler("admin-api")}
	router := NewRouter(o)
	o.Config.Server.AdminPath = "control-room"
	for _, tc := range []struct{ path, want string }{
		{"/server/control-room/users", "admin"},
		{"/api/v1/server/control-room/users", "admin-api"},
	} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if recorder.Code != http.StatusOK || recorder.Body.String() != tc.want {
			t.Errorf("GET %s = %d %q, want 200 %q", tc.path, recorder.Code, recorder.Body.String(), tc.want)
		}
	}
	stale := httptest.NewRecorder()
	router.ServeHTTP(stale, httptest.NewRequest(http.MethodGet, "/server/administration/users", nil))
	if stale.Code != http.StatusNotFound {
		t.Fatalf("old admin route status = %d, want 404", stale.Code)
	}
}

// stubHandler returns a handler that writes a fixed body, so a route
// test can prove which handler a pattern reached.
func stubHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	})
}
