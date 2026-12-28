package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

// listRequest builds a request from the given TCP peer.
func listRequest(ip string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/records", nil)
	req.RemoteAddr = ip + ":41000"
	return req
}

func TestBlocklistDomainTargetsRejectBeforeHandler(t *testing.T) {
	for _, test := range []struct {
		name   string
		method string
		target string
		body   string
		want   bool
	}{
		{name: "origin", method: http.MethodGet, target: "https://blocked.example/path", want: true},
		{name: "referer fallback", method: http.MethodGet, target: "https://blocked.example/path", want: true},
		{name: "submitted email", method: http.MethodPost, body: `{"email":"person@blocked.example"}`, want: true},
		{name: "stored URL", method: http.MethodPost, body: `{"url":"https://blocked.example/path"}`, want: true},
		{name: "server host is not checked", method: http.MethodGet, target: "https://allowed.example/path", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, "https://server.example/submit", strings.NewReader(test.body))
			switch test.name {
			case "origin":
				req.Header.Set("Origin", test.target)
			case "referer fallback", "server host is not checked":
				req.Header.Set("Referer", test.target)
			default:
				req.Header.Set("Content-Type", "application/json")
			}
			reached := false
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				if test.body != "" {
					payload, err := io.ReadAll(r.Body)
					if err != nil || string(payload) != test.body {
						t.Errorf("handler body = %q, err = %v", payload, err)
					}
				}
				w.WriteHeader(http.StatusOK)
			})
			opts := BlocklistOptions{Enabled: true, MatchDomain: func(value string) bool { return strings.Contains(value, "blocked.example") }}
			rec := httptest.NewRecorder()
			Blocklist(opts)(handler).ServeHTTP(rec, req)
			if test.want && (rec.Code != http.StatusForbidden || reached) {
				t.Fatalf("response = %d, handler reached = %v; want rejected before handler", rec.Code, reached)
			}
			if !test.want && (!reached || rec.Code != http.StatusOK) {
				t.Fatalf("response = %d, handler reached = %v; want request served", rec.Code, reached)
			}
		})
	}
}

func TestNewCIDRMatcher(t *testing.T) {
	cases := []struct {
		name      string
		entries   []string
		candidate string
		want      bool
		reason    string
	}{
		{
			name:      "cidr block covers a member",
			entries:   []string{"10.0.0.0/8"},
			candidate: "10.4.5.6",
			want:      true,
			reason:    "an operator listing a block means every address inside it",
		},
		{
			name:      "cidr block excludes an outsider",
			entries:   []string{"10.0.0.0/8"},
			candidate: "203.0.113.9",
			reason:    "a block must not widen beyond its mask",
		},
		{
			name:      "bare address matches itself",
			entries:   []string{"203.0.113.9"},
			candidate: "203.0.113.9",
			want:      true,
			reason:    "a bare IP is a single-address block",
		},
		{
			name:      "bare address matches nothing else",
			entries:   []string{"203.0.113.9"},
			candidate: "203.0.113.10",
			reason:    "a single-address block must not cover its neighbour",
		},
		{
			name:      "ipv6 block covers a member",
			entries:   []string{"2001:db8::/32"},
			candidate: "2001:db8::1",
			want:      true,
			reason:    "IPv6 clients must be listable the same way as IPv4",
		},
		{
			name:      "empty entries are skipped",
			entries:   []string{"", "   ", "203.0.113.9"},
			candidate: "203.0.113.9",
			want:      true,
			reason:    "a trailing comma in server.yml must not break the list",
		},
		{
			name:      "unparseable candidate matches nothing",
			entries:   []string{"0.0.0.0/0"},
			candidate: "not-an-ip",
			reason:    "a garbage address must never satisfy even an all-addresses block",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			match, err := NewCIDRMatcher(tc.entries)
			if err != nil {
				t.Fatalf("NewCIDRMatcher error = %v: %s", err, tc.reason)
			}
			if got := match(tc.candidate); got != tc.want {
				t.Errorf("match(%q) = %v, want %v: %s", tc.candidate, got, tc.want, tc.reason)
			}
		})
	}
}

func TestNewCIDRMatcherRejectsGarbage(t *testing.T) {
	if _, err := NewCIDRMatcher([]string{"10.0.0.0/8", "definitely not an ip"}); err == nil {
		t.Error("no error for an unparseable entry: a typo in server.yml must surface at startup, not silently narrow the list")
	}
}

func TestAllowlistMarksWithoutBlocking(t *testing.T) {
	cases := []struct {
		name    string
		opts    AllowlistOptions
		ip      string
		wantHit bool
		reason  string
	}{
		{
			name:    "listed address is marked",
			opts:    AllowlistOptions{Enabled: true, Contains: func(ip string) bool { return ip == "203.0.113.9" }},
			ip:      "203.0.113.9",
			wantHit: true,
			reason:  "the later stages read this mark instead of each keeping their own exemption list",
		},
		{
			name:   "unlisted address is not marked",
			opts:   AllowlistOptions{Enabled: true, Contains: func(ip string) bool { return ip == "203.0.113.9" }},
			ip:     "198.51.100.4",
			reason: "an ordinary client must stay subject to the block-list and the limiter",
		},
		{
			name:   "disabled stage marks nothing",
			opts:   AllowlistOptions{Enabled: false, Contains: func(string) bool { return true }},
			ip:     "203.0.113.9",
			reason: "a disabled allow-list must leave every later stage fully in force",
		},
		{
			name:   "nil matcher marks nothing",
			opts:   AllowlistOptions{Enabled: true},
			ip:     "203.0.113.9",
			reason: "an unconfigured list must fail closed rather than trust everyone",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			marked := false
			handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				marked = IsAllowlisted(req.Context())
				w.WriteHeader(http.StatusOK)
			})

			rec := httptest.NewRecorder()
			Allowlist(tc.opts)(handler).ServeHTTP(rec, listRequest(tc.ip))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d: the allow-list stage must never answer a request itself", rec.Code, http.StatusOK)
			}
			if marked != tc.wantHit {
				t.Errorf("IsAllowlisted = %v, want %v: %s", marked, tc.wantHit, tc.reason)
			}
		})
	}
}

func TestDefaultOptionsWireConfiguredAllowlist(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Security.Allowlist = []config.AllowlistEntry{{CIDR: "203.0.113.0/24"}}
	options := DefaultOptions(cfg, nil)
	marked := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		marked = IsAllowlisted(req.Context())
		w.WriteHeader(http.StatusOK)
	})
	recorder := httptest.NewRecorder()
	Allowlist(options.Allowlist)(handler).ServeHTTP(recorder, listRequest("203.0.113.9"))
	if recorder.Code != http.StatusOK || !marked {
		t.Fatalf("configured allowlist response = %d, marked = %v; want 200 and trusted context", recorder.Code, marked)
	}
}

func TestBlocklist(t *testing.T) {
	blocked := func(ip string) bool { return ip == "198.51.100.4" }

	cases := []struct {
		name       string
		opts       BlocklistOptions
		ip         string
		wantStatus int
		reason     string
	}{
		{
			name:       "blocked address is refused",
			opts:       BlocklistOptions{Enabled: true, Contains: blocked},
			ip:         "198.51.100.4",
			wantStatus: http.StatusForbidden,
			reason:     "a blocked client must cost no counter write and reach no route",
		},
		{
			name:       "unblocked address passes",
			opts:       BlocklistOptions{Enabled: true, Contains: blocked},
			ip:         "203.0.113.9",
			wantStatus: http.StatusOK,
			reason:     "an address nobody blocked must be served normally",
		},
		{
			name:       "disabled stage blocks nothing",
			opts:       BlocklistOptions{Enabled: false, Contains: blocked},
			ip:         "198.51.100.4",
			wantStatus: http.StatusOK,
			reason:     "a disabled block-list is a pass-through",
		},
		{
			name:       "nil matcher blocks nothing",
			opts:       BlocklistOptions{Enabled: true},
			ip:         "198.51.100.4",
			wantStatus: http.StatusOK,
			reason:     "an unconfigured block-list must not refuse traffic",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			Blocklist(tc.opts)(okHandler).ServeHTTP(rec, listRequest(tc.ip))

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d: %s", rec.Code, tc.wantStatus, tc.reason)
			}
		})
	}
}

func TestBlocklistRejectMessageAndLogging(t *testing.T) {
	loggedIP, loggedPath := "", ""
	blockedCount := 0
	policyHits := 0
	opts := BlocklistOptions{
		Enabled:       true,
		RejectMessage: "Blocked by policy",
		LogBlocked:    true,
		Contains:      func(string) bool { return true },
		OnBlocked:     func() { blockedCount++ },
		OnPolicyHit:   func() { policyHits++ },
		Logf: func(ip, path string) {
			loggedIP, loggedPath = ip, path
		},
	}
	req := listRequest("198.51.100.4")
	req.URL.Path = "/private"
	rec := httptest.NewRecorder()
	Blocklist(opts)(okHandler).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Blocked by policy") {
		t.Fatalf("response = %d %s, want custom 403 message", rec.Code, rec.Body.String())
	}
	if loggedIP != "198.51.100.4" || loggedPath != "/private" {
		t.Fatalf("logged blocked request = %q %q", loggedIP, loggedPath)
	}
	if blockedCount != 1 {
		t.Fatalf("blocked request count = %d, want 1", blockedCount)
	}
	if policyHits != 1 {
		t.Fatalf("HTTP policy-hit notifications = %d, want 1", policyHits)
	}
}

func TestBlocklistDoesNotEmitPolicyHitForAllowedHTTPRequest(t *testing.T) {
	policyHits := 0
	opts := BlocklistOptions{
		Enabled:     true,
		Contains:    func(string) bool { return false },
		OnPolicyHit: func() { policyHits++ },
	}
	rec := httptest.NewRecorder()
	Blocklist(opts)(okHandler).ServeHTTP(rec, listRequest("198.51.100.4"))
	if rec.Code != http.StatusOK || policyHits != 0 {
		t.Fatalf("allowed request status=%d policy hits=%d, want 200 and 0", rec.Code, policyHits)
	}
}

func TestBlocklistUsesHotReloadedSettings(t *testing.T) {
	settings := BlocklistRuntimeSettings{Enabled: false, Action: "reject"}
	opts := BlocklistOptions{
		Contains:        func(string) bool { return true },
		CurrentSettings: func() BlocklistRuntimeSettings { return settings },
	}
	handler := Blocklist(opts)(okHandler)
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, listRequest("198.51.100.4"))
	if first.Code != http.StatusOK {
		t.Fatalf("disabled blocklist status=%d, want 200", first.Code)
	}
	settings = BlocklistRuntimeSettings{Enabled: true, Action: "reject", RejectMessage: "Policy updated"}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, listRequest("198.51.100.4"))
	if second.Code != http.StatusForbidden || !strings.Contains(second.Body.String(), "Policy updated") {
		t.Fatalf("updated blocklist status=%d body=%s", second.Code, second.Body.String())
	}
}

func TestBlocklistDropAbortsWithoutResponse(t *testing.T) {
	defer func() {
		if recovered := recover(); recovered != http.ErrAbortHandler {
			t.Fatalf("drop panic = %#v, want http.ErrAbortHandler", recovered)
		}
	}()
	opts := BlocklistOptions{Enabled: true, Action: "drop", Contains: func(string) bool { return true }}
	Blocklist(opts)(okHandler).ServeHTTP(httptest.NewRecorder(), listRequest("198.51.100.4"))
}

func TestAllowlistOverridesTheBlocklist(t *testing.T) {
	allow := AllowlistOptions{Enabled: true, Contains: func(ip string) bool { return ip == "10.0.0.5" }}
	block := BlocklistOptions{Enabled: true, Contains: func(ip string) bool { return ip == "10.0.0.5" }}

	rec := httptest.NewRecorder()
	Chain(Allowlist(allow), Blocklist(block))(okHandler).ServeHTTP(rec, listRequest("10.0.0.5"))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d: an explicitly allow-listed address must not be caught by a broad CIDR block", rec.Code, http.StatusOK)
	}
}

func TestAccessListsUseTheResolvedClientIP(t *testing.T) {
	req := listRequest("10.0.0.1")
	req.Header.Set(HeaderForwardedHost, "ignored.test")

	seen := ""
	opts := BlocklistOptions{
		Enabled:  true,
		ClientIP: func(*http.Request) string { return "203.0.113.9" },
		Contains: func(ip string) bool {
			seen = ip
			return false
		},
	}

	rec := httptest.NewRecorder()
	Blocklist(opts)(okHandler).ServeHTTP(rec, req)

	if seen != "203.0.113.9" {
		t.Errorf("matched against %q, want %q: behind a reverse proxy the TCP peer is the proxy, not the client", seen, "203.0.113.9")
	}
}
