package middleware

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/servertiming"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestSecurityHeadersFixedValues(t *testing.T) {
	rec := httptest.NewRecorder()
	SecurityHeaders(HeadersOptions{})(okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/records", nil))

	cases := []struct {
		header string
		want   string
		reason string
	}{
		{HeaderContentTypeOptions, ValueNoSniff, "MIME sniffing turns an uploaded text file into executable HTML"},
		{HeaderFrameOptions, ValueSameOrigin, "clickjacking control for browsers predating frame-ancestors"},
		{HeaderXSSProtection, ValueXSSBlock, "PART 11 requires the legacy filter switch for old browsers"},
		{HeaderReferrerPolicy, ValueReferrerPolicy, "a full Referer leaks paths and query strings to third parties"},
		{HeaderPermittedCrossDomain, ValueCrossDomainNone, "Adobe cross-domain policies must be refused outright"},
		{HeaderOriginAgentCluster, ValueOriginAgentCluster, "origin-keyed clustering isolates this origin's agent"},
		{HeaderCOOP, DefaultCOOP, "isolation is off by default so ordinary embedding keeps working"},
		{HeaderCOEP, DefaultCOEP, "isolation is off by default so ordinary embedding keeps working"},
		{HeaderCORP, DefaultCORP, "resources must stay loadable cross-origin by default"},
	}

	for _, tc := range cases {
		t.Run(tc.header, func(t *testing.T) {
			if got := rec.Header().Get(tc.header); got != tc.want {
				t.Errorf("%s = %q, want %q: %s", tc.header, got, tc.want, tc.reason)
			}
		})
	}
}

func TestSecurityHeadersAlwaysPresent(t *testing.T) {
	rec := httptest.NewRecorder()
	opts := HeadersOptions{ReportURL: ReportURLFunc("/api/v1")}
	SecurityHeaders(opts)(okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/records", nil))

	present := []struct {
		header string
		reason string
	}{
		{HeaderCSP, "the content security policy is the primary XSS control"},
		{HeaderPermissionsPolicy, "browser feature access must be denied by default"},
		{HeaderReportingEndpoints, "the modern Reporting API needs a named endpoint"},
		{HeaderReportTo, "the legacy Reporting API group is still what most browsers read"},
		{HeaderNEL, "network error logging reports failures the server never sees"},
	}

	for _, tc := range present {
		t.Run(tc.header, func(t *testing.T) {
			if rec.Header().Get(tc.header) == "" {
				t.Errorf("%s is empty: %s", tc.header, tc.reason)
			}
		})
	}
}

func TestSecurityHeadersUsesLiveCSPSetting(t *testing.T) {
	cfg := config.DefaultConfig()
	chain := SecurityHeaders(DefaultHeadersOptions(cfg))(okHandler)
	first := httptest.NewRecorder()
	firstRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	firstRequest.TLS = &tls.ConnectionState{}
	chain.ServeHTTP(first, firstRequest)
	if first.Header().Get(HeaderCSP) == "" {
		t.Fatal("enabled CSP header is missing")
	}
	if first.Header().Get(HeaderHSTS) == "" {
		t.Fatal("enabled HSTS header is missing on TLS")
	}
	cfg.Web.CSP.Mode = "off"
	cfg.Web.HSTS.Enabled = false
	second := httptest.NewRecorder()
	secondRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	secondRequest.TLS = &tls.ConnectionState{}
	chain.ServeHTTP(second, secondRequest)
	if second.Header().Get(HeaderCSP) != "" {
		t.Fatalf("disabled CSP header = %q", second.Header().Get(HeaderCSP))
	}
	if second.Header().Get(HeaderHSTS) != "" {
		t.Fatalf("disabled HSTS header = %q", second.Header().Get(HeaderHSTS))
	}
}

func TestSecurityHeadersRequestID(t *testing.T) {
	const fixedID = "0f4d9f2e-6a1b-4c3d-9e8f-1a2b3c4d5e6f"

	cases := []struct {
		name    string
		prelude Middleware
		reason  string
	}{
		{
			name: "an earlier stage's header is left alone",
			prelude: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					w.Header().Set(urlvars.HeaderRequestID, fixedID)
					next.ServeHTTP(w, req)
				})
			},
			reason: "stage 2 owns the ID and the header stage must never replace it",
		},
		{
			name: "the context value is restored when no stage set the header",
			prelude: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					next.ServeHTTP(w, req.WithContext(urlvars.WithRequestID(req.Context(), fixedID)))
				})
			},
			reason: "PART 11 requires the header on every response even in a partial chain",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			Chain(tc.prelude, SecurityHeaders(HeadersOptions{}))(okHandler).
				ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/records", nil))

			if got := rec.Header().Get(urlvars.HeaderRequestID); got != fixedID {
				t.Errorf("%s = %q, want %q: %s", urlvars.HeaderRequestID, got, fixedID, tc.reason)
			}
		})
	}
}

func TestSecurityHeadersCSPReportOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	SecurityHeaders(HeadersOptions{CSPMode: func() string { return "report-only" }})(okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Header().Get(HeaderCSP) != "" {
		t.Error("Content-Security-Policy is set in report-only mode: a report-only policy must not enforce")
	}
	if rec.Header().Get(HeaderCSPReportOnly) == "" {
		t.Error("Content-Security-Policy-Report-Only is empty: report-only mode must still send the policy")
	}
}

func TestSecurityHeadersHSTS(t *testing.T) {
	cases := []struct {
		name   string
		hsts   config.HSTS
		useTLS bool
		want   string
		reason string
	}{
		{
			name:   "enabled over tls",
			hsts:   config.HSTS{Enabled: true, MaxAge: 63072000},
			useTLS: true,
			want:   "max-age=63072000",
			reason: "PART 11 requires HSTS on every TLS response",
		},
		{
			name:   "subdomains and preload",
			hsts:   config.HSTS{Enabled: true, MaxAge: 63072000, IncludeSubdomains: true, Preload: true},
			useTLS: true,
			want:   "max-age=63072000; includeSubDomains; preload",
			reason: "the preload list requires both directives in this order",
		},
		{
			name:   "enabled over plaintext",
			hsts:   config.HSTS{Enabled: true, MaxAge: 63072000},
			useTLS: false,
			want:   "",
			reason: "RFC 6797 forbids HSTS on a non-TLS response",
		},
		{
			name:   "disabled",
			hsts:   config.HSTS{Enabled: false, MaxAge: 63072000},
			useTLS: true,
			want:   "",
			reason: "a disabled block must emit nothing at all",
		},
		{
			name:   "zero max age is the emergency disable",
			hsts:   config.HSTS{Enabled: true, MaxAge: 0},
			useTLS: true,
			want:   "",
			reason: "max-age=0 would leave the directive present with no effect",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.useTLS {
				req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
			}
			rec := httptest.NewRecorder()
			SecurityHeaders(HeadersOptions{HSTS: tc.hsts})(okHandler).ServeHTTP(rec, req)

			if got := rec.Header().Get(HeaderHSTS); got != tc.want {
				t.Errorf("%s = %q, want %q: %s", HeaderHSTS, got, tc.want, tc.reason)
			}
		})
	}
}

func TestSecurityHeadersClearSiteData(t *testing.T) {
	defaultOptions := HeadersOptions{CurrentWebHeaders: func() config.WebHeaders {
		return config.DefaultConfig().Web.Headers
	}}
	cases := []struct {
		name   string
		path   string
		want   string
		reason string
	}{
		{"logout", "/server/auth/logout", ValueClearSiteData, "logging out must drop the browser's local state"},
		{"signout", "/signout", ValueClearSiteData, "the signout spelling revokes just as much as logout"},
		{"API revoke", "/api/v1/tokens/revoke", "", "bearer API revocation is not a browser response"},
		{"account delete", "/account/delete", ValueClearSiteData, "a deleted account must leave nothing behind locally"},
		{"ordinary path", "/records", "", "a normal response must not wipe the browser's storage"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			SecurityHeaders(defaultOptions)(okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))

			if got := rec.Header().Get(HeaderClearSiteData); got != tc.want {
				t.Errorf("%s = %q, want %q: %s", HeaderClearSiteData, got, tc.want, tc.reason)
			}
		})
	}

	t.Run("logout toggle", func(t *testing.T) {
		options := HeadersOptions{CurrentWebHeaders: func() config.WebHeaders {
			return config.WebHeaders{ClearSiteDataOnLogout: false}
		}}
		response := httptest.NewRecorder()
		SecurityHeaders(options)(okHandler).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/auth/logout", nil))
		if got := response.Header().Get(HeaderClearSiteData); got != "" {
			t.Fatalf("logout Clear-Site-Data = %q, want omitted", got)
		}
	})
	t.Run("execution contexts only on token revoke", func(t *testing.T) {
		options := HeadersOptions{CurrentWebHeaders: func() config.WebHeaders {
			return config.WebHeaders{ClearSiteDataOnLogout: true, ClearSiteDataExecutionContexts: true}
		}}
		response := httptest.NewRecorder()
		SecurityHeaders(options)(okHandler).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/4/revoke", nil))
		if got := response.Header().Get(HeaderClearSiteData); got != ValueClearSiteDataExecutionContexts {
			t.Fatalf("token revoke Clear-Site-Data = %q, want %q", got, ValueClearSiteDataExecutionContexts)
		}
	})
}

func TestDefaultCSPIncludesLearnedOrigins(t *testing.T) {
	policy := DefaultCSP("/api/v1", []string{"https://app.example.test", "*", ""})

	if !strings.Contains(policy, "connect-src 'self' https://app.example.test") {
		t.Errorf("policy = %q: a learned origin must be appended to connect-src", policy)
	}
	if strings.Contains(policy, "connect-src 'self' https://app.example.test *") {
		t.Errorf("policy = %q: the CORS wildcard must never widen connect-src", policy)
	}
	if !strings.Contains(policy, "report-uri /api/v1/server/reports/csp") {
		t.Errorf("policy = %q: the report-uri fallback must use the configured API base", policy)
	}
	if !strings.Contains(policy, "object-src 'none'") {
		t.Errorf("policy = %q: plugin content must stay blocked", policy)
	}
}

func TestDefaultHeadersCSPAllowsOnlyConfiguredTrackingProvider(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Tracking = config.Tracking{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}
	policy := DefaultHeadersOptions(cfg).ContentSecurityPolicy
	if !strings.Contains(policy, "script-src 'self' https://analytics.example.test") {
		t.Fatalf("tracking script host missing from CSP: %s", policy)
	}
	if !strings.Contains(policy, "connect-src 'self' https://analytics.example.test") {
		t.Fatalf("tracking connect host missing from CSP: %s", policy)
	}
	for _, directive := range strings.Split(policy, "; ") {
		if strings.HasPrefix(directive, "script-src ") {
			for _, source := range strings.Fields(directive)[1:] {
				if source == "unsafe-inline" || source == "*" || source == "https:" {
					t.Fatalf("tracking configuration weakened script-src: %s", directive)
				}
			}
		}
	}
}

func TestDefaultPermissionsPolicyIsDeterministic(t *testing.T) {
	first := DefaultPermissionsPolicy()
	second := DefaultPermissionsPolicy()

	if first != second {
		t.Fatalf("policy differs between calls:\n%q\n%q: the feature list must be ordered, not a map", first, second)
	}
	if !strings.HasPrefix(first, "accelerometer=()") {
		t.Errorf("policy = %q: the ordered list must start with its first entry", first)
	}
	if !strings.Contains(first, "geolocation=()") {
		t.Errorf("policy = %q: sensor access must be denied outright", first)
	}
	if !strings.Contains(first, "fullscreen=(self)") {
		t.Errorf("policy = %q: features the app itself uses must be scoped to its own origin", first)
	}
}

func TestReportURLFunc(t *testing.T) {
	build := ReportURLFunc("/api/v1")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "redxt.example.test"
	if got, want := build(req), "http://redxt.example.test/api/v1/server/reports/default"; got != want {
		t.Errorf("endpoint = %q, want %q: the endpoint must follow the host the client used", got, want)
	}

	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	if got, want := build(req), "https://redxt.example.test/api/v1/server/reports/default"; got != want {
		t.Errorf("endpoint = %q, want %q: a TLS request must report to an https endpoint", got, want)
	}
}

func TestReportingHeadersSeparateNELGroupAndUseLiveSettings(t *testing.T) {
	cfg := config.DefaultConfig()
	chain := SecurityHeaders(DefaultHeadersOptions(cfg))(okHandler)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "redxt.example.test"
	first := httptest.NewRecorder()
	chain.ServeHTTP(first, req)
	if got, want := first.Header().Get(HeaderReportingEndpoints), `default="http://redxt.example.test/api/v1/server/reports/default", nel="http://redxt.example.test/api/v1/server/reports/nel"`; got != want {
		t.Fatalf("Reporting-Endpoints = %q, want %q", got, want)
	}
	if got := first.Header().Get(HeaderReportTo); !strings.Contains(got, `"group":"default"`) || !strings.Contains(got, `"group":"nel"`) || !strings.Contains(got, `/server/reports/nel`) {
		t.Fatalf("Report-To lacks separate default and NEL groups: %q", got)
	}
	if got, want := first.Header().Get(HeaderNEL), `{"report_to":"nel","max_age":2592000,"include_subdomains":true,"failure_fraction":1}`; got != want {
		t.Fatalf("NEL = %q, want %q", got, want)
	}
	cfg.Web.Headers.NELEnabled = false
	second := httptest.NewRecorder()
	chain.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := second.Header().Get(HeaderNEL); got != "" {
		t.Fatalf("disabled NEL header = %q, want omitted", got)
	}
}

func TestCSPReportingCanBeDisabledWithoutChangingOtherPolicy(t *testing.T) {
	cfg := config.DefaultConfig()
	chain := SecurityHeaders(DefaultHeadersOptions(cfg))(okHandler)
	cfg.Web.CSP.ReportsEnabled = false
	rec := httptest.NewRecorder()
	chain.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	policy := rec.Header().Get(HeaderCSP)
	if strings.Contains(policy, "report-to") || strings.Contains(policy, "report-uri") {
		t.Fatalf("disabled CSP reporting directives remain: %q", policy)
	}
	if !strings.Contains(policy, "default-src 'self'") {
		t.Fatalf("disabling CSP reports changed the rest of the policy: %q", policy)
	}
}

func TestServerTimingIsDebugOnlyAndConfigurable(t *testing.T) {
	for _, test := range []struct {
		name    string
		debug   bool
		enabled bool
		want    bool
	}{
		{name: "production", debug: false, enabled: true, want: false},
		{name: "debug enabled", debug: true, enabled: true, want: true},
		{name: "debug disabled by config", debug: true, enabled: false, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := HeadersOptions{Debug: test.debug, CurrentWebHeaders: func() config.WebHeaders {
				return config.WebHeaders{ServerTimingInDebugOnly: test.enabled}
			}}
			rec := httptest.NewRecorder()
			SecurityHeaders(opts)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			got := rec.Header().Get("Server-Timing") != ""
			if got != test.want {
				t.Fatalf("Server-Timing present = %t, want %t", got, test.want)
			}
		})
	}
}

func TestServerTimingIncludesRequestSubsystems(t *testing.T) {
	opts := HeadersOptions{Debug: true, CurrentWebHeaders: func() config.WebHeaders {
		return config.WebHeaders{ServerTimingInDebugOnly: true}
	}}
	rec := httptest.NewRecorder()
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		servertiming.Add(req.Context(), "db", time.Millisecond)
		servertiming.AddResponse(w, "render", 2*time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	})
	SecurityHeaders(opts)(handler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	got := rec.Header().Get("Server-Timing")
	for _, metric := range []string{"db;dur=1.0", "render;dur=2.0", "total;dur="} {
		if !strings.Contains(got, metric) {
			t.Errorf("Server-Timing = %q, missing %q", got, metric)
		}
	}
}
