package startup

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/metrics"
	"github.com/webappsgo/redxt/src/server/middleware"
)

// getURL performs a bounded GET so a hung listener fails the test
// instead of stalling the run.
func getURL(t *testing.T, url string, headers map[string]string) *http.Response {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s error = %v", url, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// TestStartBindsTheHTTPListener covers step 18: once Start returns, the
// listener is bound and the PART 13 health document is being served.
func TestStartBindsTheHTTPListener(t *testing.T) {
	t.Setenv("DOMAIN", "node.example.com")
	server, _ := startForTest(t, testArgs(t))

	urls := server.listenURLs()
	if len(urls) != 1 {
		t.Fatalf("listenURLs() = %v, want exactly the HTTP listener", urls)
	}
	if !strings.HasPrefix(urls[0], "http://") {
		t.Fatalf("listen URL = %q, want an http:// URL", urls[0])
	}

	resp := getURL(t, urls[0]+"/server/healthz", map[string]string{"Accept": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the health document: %v", err)
	}
	var doc health.Response
	if err := json.Unmarshal(responseBody, &doc); err != nil {
		t.Fatalf("decoding the health document: %v", err)
	}
	var healthDetails struct {
		Checks map[string]string `json:"checks"`
	}
	if err := json.Unmarshal(responseBody, &healthDetails); err != nil {
		t.Fatalf("decoding health checks: %v", err)
	}
	if doc.Status != health.StatusDegraded && doc.Status != health.StatusHealthy {
		t.Fatalf("status = %q, want healthy or degraded", doc.Status)
	}
	if doc.Status == health.StatusHealthy {
		for key, status := range healthDetails.Checks {
			if status != health.CheckOK {
				t.Errorf("healthy response checks.%s = %q, want %q", key, status, health.CheckOK)
			}
		}
	} else {
		degradedCheck := false
		for _, status := range healthDetails.Checks {
			if status != health.CheckOK {
				degradedCheck = true
			}
		}
		if !degradedCheck {
			t.Fatalf("degraded response has no non-OK component check: checks=%v", healthDetails.Checks)
		}
	}
	if doc.Checks.Database != health.CheckOK {
		t.Errorf("checks.database = %q, want %q", doc.Checks.Database, health.CheckOK)
	}
	if doc.Checks.DNSListener != health.CheckOK {
		t.Errorf("checks.dns_listener = %q, want %q", doc.Checks.DNSListener, health.CheckOK)
	}
	if doc.Checks.Forwarders == "" {
		t.Error("checks.forwarders is empty despite the configured default forwarder pair")
	}
	if doc.Checks.Scheduler != health.CheckOK {
		t.Errorf("checks.scheduler = %q, want %q", doc.Checks.Scheduler, health.CheckOK)
	}
	if doc.Features.Authoritative != (server.DNS != nil) {
		t.Errorf("features.authoritative = %t, want listener state %t", doc.Features.Authoritative, server.DNS != nil)
	}
	if doc.Features.DoT != (server.DoT != nil) {
		t.Errorf("features.dot = %t, want listener state %t", doc.Features.DoT, server.DoT != nil)
	}
	if doc.Features.DoH != (server.DNSQuery != nil && server.SSL != nil && server.Config.HTTPSPort() > 0) {
		t.Errorf("features.doh = %t, want active HTTPS DNS route state", doc.Features.DoH)
	}
	if doc.Features.DoQ != (server.DoQ != nil) {
		t.Errorf("features.doq = %t, want listener state %t", doc.Features.DoQ, server.DoQ != nil)
	}
	if doc.Features.Filtering != (server.Blocklists != nil && server.Config.Server.Security.Blocklists.Enabled) {
		t.Errorf("features.filtering = %t, want configured filter state", doc.Features.Filtering)
	}
	if doc.Features.Tor.State == "" || doc.Features.Tor.Status == "" {
		t.Errorf("Tor lifecycle fields = (%q, %q), want public state and status", doc.Features.Tor.State, doc.Features.Tor.Status)
	}
	if doc.Features.I2P.State == "" || doc.Features.I2P.Status == "" {
		t.Errorf("I2P lifecycle fields = (%q, %q), want public state and status", doc.Features.I2P.State, doc.Features.I2P.Status)
	}
	swaggerResponse := getURL(t, urls[0]+server.Config.APIBasePath()+"/server/swagger", nil)
	if swaggerResponse.StatusCode != http.StatusOK {
		t.Fatalf("OpenAPI status = %d, want %d", swaggerResponse.StatusCode, http.StatusOK)
	}
	var openAPI struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.NewDecoder(swaggerResponse.Body).Decode(&openAPI); err != nil {
		t.Fatalf("decoding served OpenAPI document: %v", err)
	}
	if _, ok := openAPI.Paths[server.Config.APIBasePath()+"/server/healthz"]; !ok {
		t.Error("served OpenAPI document is missing the canonical health route")
	}
	if _, ok := openAPI.Paths[server.Config.APIBasePath()+server.Config.AdminBasePath()+"/{admin_username}/profile/security"]; ok {
		t.Error("served public OpenAPI document includes an operator-only admin profile route")
	}
	if host := server.URLVars.StartupFQDN(); host == "" {
		if len(openAPI.Servers) != 0 {
			t.Errorf("served OpenAPI servers = %+v, want no guessed server URL", openAPI.Servers)
		}
	} else if len(openAPI.Servers) != 1 || openAPI.Servers[0].URL == "" {
		t.Errorf("served OpenAPI servers = %+v, want the resolved request origin", openAPI.Servers)
	}
	graphqlURL := urls[0] + server.Config.APIBasePath() + "/server/graphql"
	graphqlBody := strings.NewReader(`{"query":"{ health { status } }"}`)
	graphqlCtx, graphqlCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer graphqlCancel()
	graphqlRequest, err := http.NewRequestWithContext(graphqlCtx, http.MethodPost, graphqlURL, graphqlBody)
	if err != nil {
		t.Fatalf("building GraphQL request: %v", err)
	}
	graphqlRequest.Header.Set("Content-Type", "application/json")
	graphqlResponse, err := http.DefaultClient.Do(graphqlRequest)
	if err != nil {
		t.Fatalf("POST %s: %v", graphqlURL, err)
	}
	t.Cleanup(func() { _ = graphqlResponse.Body.Close() })
	var graphResult struct {
		Data   map[string]map[string]any `json:"data"`
		Errors []json.RawMessage         `json:"errors"`
	}
	if err := json.NewDecoder(graphqlResponse.Body).Decode(&graphResult); err != nil {
		t.Fatalf("decoding GraphQL response: %v", err)
	}
	if graphqlResponse.StatusCode != http.StatusOK || len(graphResult.Errors) != 0 || graphResult.Data["health"]["status"] == nil {
		t.Errorf("GraphQL health response = status %d, data %#v, errors %s", graphqlResponse.StatusCode, graphResult.Data, graphResult.Errors)
	}
	adminAPI := getURL(t, urls[0]+server.Config.APIBasePath()+server.Config.AdminBasePath()+"/ssl", map[string]string{"Accept": "application/json"})
	if adminAPI.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated admin SSL API status = %d, want %d", adminAPI.StatusCode, http.StatusUnauthorized)
	}
	if got := adminAPI.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("admin SSL API content type = %q, want application/json", got)
	}
}

func TestHealthRoutesShareTheCanonicalSnapshot(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	base := server.listenURLs()[0]
	apiBase := server.Config.APIBasePath()
	paths := []string{
		"/server/healthz",
		"/api/healthz",
		apiBase + "/server/healthz",
	}
	var canonical health.Response
	for index, path := range paths {
		response := getURL(t, base+path, map[string]string{"Accept": "application/json"})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, response.StatusCode)
		}
		var got health.Response
		if err := json.NewDecoder(response.Body).Decode(&got); err != nil {
			t.Fatalf("decode %s health response: %v", path, err)
		}
		if index == 0 {
			canonical = got
			continue
		}
		if got.Status != canonical.Status || got.Version != canonical.Version ||
			!reflect.DeepEqual(got.Cluster, canonical.Cluster) ||
			!reflect.DeepEqual(got.Features, canonical.Features) ||
			!reflect.DeepEqual(got.Checks, canonical.Checks) {
			t.Errorf("GET %s disagrees with /server/healthz: status/version/cluster/features/checks differ", path)
		}
	}

	apiText := getURL(t, base+apiBase+"/server/healthz.txt", map[string]string{"Accept": "text/plain"})
	if apiText.StatusCode != http.StatusOK {
		t.Fatalf("GET API health text status = %d, want 200", apiText.StatusCode)
	}
	body, err := io.ReadAll(apiText.Body)
	if err != nil {
		t.Fatalf("read API health text: %v", err)
	}
	for _, required := range []string{"status: " + canonical.Status, "version: " + canonical.Version, "checks.database: ok", "stats.requests_total:"} {
		if !strings.Contains(string(body), required) {
			t.Errorf("API health text is missing %q", required)
		}
	}
}

func TestHTTPListenerServesDoH(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	query := new(mdns.Msg)
	query.SetQuestion("outside.example.", mdns.TypeA)
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		server.listenURLs()[0]+"/dns-query", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("X-Forwarded-Proto", "https")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if got := response.Header.Get("Content-Type"); got != "application/dns-message" {
		t.Fatalf("Content-Type = %q, want application/dns-message", got)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var message mdns.Msg
	if err := message.Unpack(body); err != nil {
		t.Fatalf("unpack DoH response: %v", err)
	}
	if message.Rcode != mdns.RcodeRefused {
		t.Fatalf("DNS response code = %s, want REFUSED for an unhosted zone", mdns.RcodeToString[message.Rcode])
	}
}

// TestStartAdvertisesTheBoundPort proves the announced URL carries the
// port the kernel actually assigned rather than the configured value,
// which matters on the first run, where the port is chosen at random.
func TestStartAdvertisesTheBoundPort(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))

	want := ":" + strconv.Itoa(server.Config.Server.Port)
	if got := server.listenURLs()[0]; !strings.HasSuffix(got, want) {
		t.Errorf("listen URL = %q, want it to end in %q", got, want)
	}
}

// TestShutdownClosesTheListener covers the teardown half: the port must
// be released before the databases behind it close.
func TestShutdownClosesTheListener(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	url := server.listenURLs()[0] + "/server/healthz"

	if err := server.Shutdown(); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if server.HTTP != nil {
		t.Error("HTTP server is still held after shutdown")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v", err)
	}
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("the listener still answered after shutdown with status %d", resp.StatusCode)
	}
}

// TestHealthProbeReportsTheDatabases covers the probe's one live check.
func TestHealthProbeReportsTheDatabases(t *testing.T) {
	tests := []struct {
		name  string
		close bool
		want  string
	}{
		{name: "both stores open", close: false, want: health.CheckOK},
		{name: "a closed store fails the check", close: true, want: health.CheckError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, _ := startForTest(t, testArgs(t))
			if tt.close {
				if err := server.UsersDB.Close(); err != nil {
					t.Fatalf("closing the users database: %v", err)
				}
			}

			server.refreshHealthSnapshot(context.Background())
			snap := server.healthProbe(context.Background())
			if snap.Checks.Database != tt.want {
				t.Errorf("checks.database = %q, want %q", snap.Checks.Database, tt.want)
			}
			if snap.Checks.Zones != tt.want {
				t.Errorf("checks.zones = %q, want %q", snap.Checks.Zones, tt.want)
			}
		})
	}
}

func TestHealthSnapshotReportsEnabledOptionalFeatures(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	tests := []struct {
		name              string
		users             bool
		organizations     bool
		wantMultiUser     bool
		wantOrganizations bool
		wantCustomDomains bool
	}{
		{name: "disabled", wantMultiUser: false, wantOrganizations: false, wantCustomDomains: false},
		{name: "users enabled", users: true, wantMultiUser: true},
		{name: "organizations enabled", users: true, organizations: true, wantMultiUser: true, wantOrganizations: true, wantCustomDomains: true},
		{name: "users without organizations", users: true, wantMultiUser: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server.Config.Server.Users.Enabled = tt.users
			server.Config.Server.Orgs.Enabled = tt.organizations
			server.refreshHealthSnapshot(context.Background())
			got := server.healthProbe(context.Background()).Features
			if got.MultiUser != tt.wantMultiUser || got.Organizations != tt.wantOrganizations || got.CustomDomains != tt.wantCustomDomains {
				t.Errorf("optional feature health = (users %t, organizations %t, custom domains %t), want (%t, %t, %t)",
					got.MultiUser, got.Organizations, got.CustomDomains,
					tt.wantMultiUser, tt.wantOrganizations, tt.wantCustomDomains)
			}
		})
	}
}

func TestHealthProbeUsesLiveRequestAndDNSCounters(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	for range 3 {
		server.Metrics.RecordHealthRequest(time.Now().UTC())
	}
	query := new(mdns.Msg)
	query.SetQuestion("missing.example.", mdns.TypeA)
	server.DNSQuery.Answer(context.Background(), query)

	server.refreshHealthSnapshot(context.Background())
	snapshot := server.healthProbe(context.Background())
	if snapshot.Checks.Zones != health.CheckOK {
		t.Fatalf("checks.zones = %q, want %q", snapshot.Checks.Zones, health.CheckOK)
	}
	if snapshot.Stats.RequestsTotal != 3 || snapshot.Stats.Requests24h != 3 || snapshot.Stats.ActiveConns != 0 {
		t.Errorf("HTTP stats = (total %d, 24h %d, active %d), want (3, 3, 0) without an accepted connection", snapshot.Stats.RequestsTotal, snapshot.Stats.Requests24h, snapshot.Stats.ActiveConns)
	}
	if snapshot.Stats.QueriesTotal != 1 || snapshot.Stats.Queries24h != 1 {
		t.Errorf("DNS stats = (total %d, 24h %d), want (1, 1)", snapshot.Stats.QueriesTotal, snapshot.Stats.Queries24h)
	}
	if snapshot.Stats.ZonesTotal != 0 || snapshot.Stats.RecordsTotal != 0 {
		t.Errorf("empty DNS stats = (zones %d, records %d), want (0, 0)", snapshot.Stats.ZonesTotal, snapshot.Stats.RecordsTotal)
	}
	server.Metrics = metrics.New("redxt")
	server.refreshHealthSnapshot(context.Background())
	persisted := server.healthProbe(context.Background()).Stats
	if persisted.RequestsTotal != 3 || persisted.Requests24h != 3 {
		t.Errorf("reloaded HTTP stats = (total %d, 24h %d), want persisted (3, 3)", persisted.RequestsTotal, persisted.Requests24h)
	}
}

func TestHTTPPolicyWebhookIsPrivacySafeAndDNSDoesNotTriggerIt(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	if server.Blocklists == nil {
		t.Fatal("blocklist manager is unavailable")
	}
	blocklistDir := filepath.Join(server.Paths.Data, "security", "blocklists")
	if err := os.MkdirAll(blocklistDir, 0o700); err != nil {
		t.Fatalf("create test blocklist directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(blocklistDir, "policy_test.txt"), []byte("blocked.example.test\n"), 0o600); err != nil {
		t.Fatalf("write test blocklist: %v", err)
	}
	server.Blocklists.Load([]blocklist.Source{{
		ID: "policy_test", Type: blocklist.TypeDomain, URL: "https://lists.example.test/policy.txt",
		Format: blocklist.FormatPlain, Enabled: true,
	}})
	server.Config.Server.Security.Blocklists.Enabled = true
	server.Config.Server.Contact.Security.Webhooks = map[string]string{"generic": "https://hooks.example.test/receive"}
	server.Config.Server.Contact.Security.WebhookSecrets = map[string]string{"generic": "policy-test-signing-key"}

	requestURL := server.listenURLs()[0] + "/server/healthz?probe_name=private-query.example.test"
	response := getURL(t, requestURL, map[string]string{"Origin": "https://blocked.example.test"})
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("blocklisted HTTP status = %d, want %d", response.StatusCode, http.StatusForbidden)
	}

	var payload string
	if err := server.ServerDB.QueryRowContext(context.Background(), `SELECT payload FROM outbound_webhook_deliveries`).Scan(&payload); err != nil {
		t.Fatalf("read HTTP policy webhook payload: %v", err)
	}
	for _, forbidden := range []string{"/server/healthz", "blocked.example.test", "private-query.example.test", "127.0.0.1"} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("policy webhook payload contains private request data %q: %s", forbidden, payload)
		}
	}
	if !strings.Contains(payload, `"event":"policy_hit"`) || !strings.Contains(payload, `"subject":"HTTP request blocked by policy"`) {
		t.Fatalf("policy webhook payload lacks the expected summary: %s", payload)
	}

	query := new(mdns.Msg)
	query.SetQuestion("private-query.example.test.", mdns.TypeA)
	server.DNSQuery.Answer(context.Background(), query)
	var count int
	if err := server.ServerDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM outbound_webhook_deliveries`).Scan(&count); err != nil {
		t.Fatalf("count policy webhook deliveries after DNS query: %v", err)
	}
	if count != 1 {
		t.Fatalf("outbound webhooks after one HTTP policy rejection and one DNS query = %d, want 1", count)
	}
}

func TestHealthSnapshotReportsApplicationCacheHitRatio(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	ctx := context.Background()
	if _, _, err := server.healthCache.Get(ctx, "health-stat-miss"); err != nil {
		t.Fatalf("cache miss: %v", err)
	}
	if err := server.healthCache.Set(ctx, "health-stat-hit", []byte("value"), time.Minute); err != nil {
		t.Fatalf("cache Set: %v", err)
	}
	if _, found, err := server.healthCache.Get(ctx, "health-stat-hit"); err != nil || !found {
		t.Fatalf("cache hit = (found %t, err %v), want (true, nil)", found, err)
	}
	wantRatio := cache.HitRatio()
	readsBeforeRefresh := cache.Usage()

	server.refreshHealthSnapshot(ctx)
	snapshot := server.healthProbe(ctx)
	if snapshot.Stats.CacheHitRatio != wantRatio {
		t.Fatalf("stats.cache_hit_ratio = %v, want %v", snapshot.Stats.CacheHitRatio, wantRatio)
	}
	if got := cache.Usage(); got != readsBeforeRefresh {
		t.Fatalf("health probe changed application cache usage: before=%+v after=%+v", readsBeforeRefresh, got)
	}
}

func TestHealthSnapshotIncludesRecentlyBlockedRequests(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	manager, err := blocklist.NewManager(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	manager.RecordBlocked()
	manager.RecordBlocked()
	server.Blocklists = manager

	server.refreshHealthSnapshot(context.Background())
	if got := server.healthProbe(context.Background()).Stats.Blocked24h; got != 2 {
		t.Fatalf("stats.blocked_24h = %d, want 2", got)
	}
}

func TestHealthProbeReportsInFlightHTTPRequests(t *testing.T) {
	s := &Server{Metrics: metrics.New("redxt")}
	h := metrics.Middleware(s.Metrics, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshot := s.healthProbe(r.Context())
		if snapshot.Stats.ActiveConns != 1 {
			t.Errorf("active_connections = %d, want health request counted", snapshot.Stats.ActiveConns)
		}
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
}

func TestHealthProbeReadsCachedDatabaseStatus(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	server.refreshHealthSnapshot(context.Background())
	if err := server.UsersDB.Close(); err != nil {
		t.Fatalf("closing the users database: %v", err)
	}
	snapshot := server.healthProbe(context.Background())
	if got := snapshot.Checks.Database; got != health.CheckOK {
		t.Fatalf("cached checks.database = %q after closing the database, want %q", got, health.CheckOK)
	}
	if got := snapshot.Checks.Disk; got != health.CheckOK {
		t.Fatalf("checks.disk = %q for writable data volume, want %q", got, health.CheckOK)
	}
	server.refreshHealthSnapshot(context.Background())
	if got := server.healthProbe(context.Background()).Checks.Database; got != health.CheckError {
		t.Fatalf("refreshed checks.database = %q after closing the database, want %q", got, health.CheckError)
	}
}

func TestHealthDiskCheckFailsWhenDataDirectoryIsMissing(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	server.Paths.Data = filepath.Join(server.Paths.Data, "missing")
	server.refreshHealthSnapshot(context.Background())
	if got := server.healthProbe(context.Background()).Checks.Disk; got != health.CheckError {
		t.Fatalf("checks.disk = %q for missing data directory, want %q", got, health.CheckError)
	}
}

func TestHealthProbeReportsRateLimitFallback(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	server.rateLimitFallback.Store(true)

	server.refreshHealthSnapshot(context.Background())
	snap := server.healthProbe(context.Background())
	if !snap.Features.Cache.Fallback {
		t.Error("features.cache.fallback = false, want true while local counters enforce limits")
	}
	if snap.Checks.Cache != health.CheckError {
		t.Errorf("checks.cache = %q, want %q during fallback", snap.Checks.Cache, health.CheckError)
	}
	if got := health.Overall(health.State{}, snap.Checks); got != health.StatusDegraded {
		t.Errorf("overall health = %q, want %q during cache fallback", got, health.StatusDegraded)
	}

	server.rateLimitFallback.Store(false)
	server.refreshHealthSnapshot(context.Background())
	snap = server.healthProbe(context.Background())
	if snap.Features.Cache.Fallback {
		t.Error("features.cache.fallback remained true after primary recovery")
	}
	if snap.Checks.Cache != health.CheckOK {
		t.Errorf("checks.cache = %q, want %q after recovery", snap.Checks.Cache, health.CheckOK)
	}
	if err := server.healthCache.Close(); err != nil {
		t.Fatalf("closing the cache probe backend: %v", err)
	}
	server.healthCache = nil
	server.refreshHealthSnapshot(context.Background())
	snap = server.healthProbe(context.Background())
	if snap.Checks.Cache != health.CheckError || !snap.Features.Cache.Fallback {
		t.Errorf("cache failure health = (%q, fallback %v), want (error, true)", snap.Checks.Cache, snap.Features.Cache.Fallback)
	}
}

func TestRateLimitCountersFlushAndRestore(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	now := time.Now().UTC()
	identifier := "203.0.113.77"
	request := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	request.RemoteAddr = "203.0.113.44:41000"
	response := httptest.NewRecorder()
	server.middleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)
	var persisted int
	if err := server.ServerDB.DB.QueryRow(`SELECT COUNT(*) FROM rate_limits WHERE identifier = ?`, "203.0.113.44").Scan(&persisted); err != nil {
		t.Fatalf("inspect counters before flush: %v", err)
	}
	if persisted != 0 {
		t.Fatalf("rate-limit request wrote %d rows before the 30-second flush", persisted)
	}

	if decision, err := server.rateLimitMemory.Allow(identifier, middleware.BucketLogin, 1, middleware.DefaultLoginWindow, now); err != nil || !decision.Allowed {
		t.Fatalf("seed in-memory counter = %+v, %v", decision, err)
	}
	if err := server.flushRateLimitCounters(); err != nil {
		t.Fatalf("flush rate-limit counters: %v", err)
	}

	counters, err := server.rateLimitSQL.LoadCounters(now.Add(-middleware.DefaultAuthLongWindow))
	if err != nil {
		t.Fatalf("load rate-limit counters: %v", err)
	}
	restored := middleware.NewMemoryStore()
	restored.Restore(counters, middleware.RateLimitWindows(server.Config.Server.RateLimit), now.Add(time.Second))
	decision, err := restored.Allow(identifier, middleware.BucketLogin, 1, middleware.DefaultLoginWindow, now.Add(time.Second))
	if err != nil {
		t.Fatalf("restored rate-limit check: %v", err)
	}
	if decision.Allowed {
		t.Fatal("restored durable counter did not enforce the login limit")
	}
}

// TestHealthProbeReportsShutdown proves the document flips to the
// shutting-down state while connections drain.
func TestHealthProbeReportsShutdown(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))

	server.refreshHealthSnapshot(context.Background())
	if snap := server.healthProbe(context.Background()); snap.State.ShuttingDown {
		t.Error("a running server reports itself as shutting down")
	}

	server.shuttingDown = true
	server.refreshHealthSnapshot(context.Background())
	if snap := server.healthProbe(context.Background()); !snap.State.ShuttingDown {
		t.Error("a draining server does not report itself as shutting down")
	}
}

func TestOverlayHealthMapping(t *testing.T) {
	tests := []struct {
		state       string
		status      string
		checkStatus string
	}{
		{state: "disabled", status: "disabled", checkStatus: health.CheckOK},
		{state: "no_provider", status: "disabled", checkStatus: health.CheckOK},
		{state: "starting", status: "starting", checkStatus: health.CheckOK},
		{state: "building", status: "starting", checkStatus: health.CheckOK},
		{state: "running", status: "healthy", checkStatus: health.CheckOK},
		{state: "error", status: "unavailable", checkStatus: health.CheckError},
	}
	for _, tt := range tests {
		t.Run(tt.state, func(t *testing.T) {
			if got := overlayHealthStatus(tt.state); got != tt.status {
				t.Errorf("overlayHealthStatus(%q) = %q, want %q", tt.state, got, tt.status)
			}
			if got := overlayHealthCheck(tt.state); got != tt.checkStatus {
				t.Errorf("overlayHealthCheck(%q) = %q, want %q", tt.state, got, tt.checkStatus)
			}
		})
	}
}

func TestPublicOverlayHostname(t *testing.T) {
	tests := []struct {
		name    string
		expose  bool
		address string
		want    string
	}{
		{name: "hidden while exposure is disabled", expose: false, address: "hidden.example.onion"},
		{name: "published while exposure is enabled", expose: true, address: "public.example.onion", want: "public.example.onion"},
		{name: "empty address stays empty", expose: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := publicOverlayHostname(tt.expose, tt.address); got != tt.want {
				t.Errorf("publicOverlayHostname(%t, %q) = %q, want %q", tt.expose, tt.address, got, tt.want)
			}
		})
	}
}

// TestListenURLsFallsBackToTheConfiguration covers the case where the
// banner is drawn without a bound listener, which happens only if step
// 18 was skipped: the configured address is still reported rather than
// nothing at all.
func TestListenURLsFallsBackToTheConfiguration(t *testing.T) {
	server, _ := startForTest(t, testArgs(t, "--address", "127.0.0.1"))
	server.HTTP = nil

	want := "http://127.0.0.1:" + strconv.Itoa(server.Config.Server.Port)
	got := server.listenURLs()
	if len(got) != 1 || got[0] != want {
		t.Errorf("listenURLs() = %v, want [%s]", got, want)
	}
}

// TestTLSProviderIsNilWithoutAManager guards the interface-nil trap: a
// nil manager must not be handed to the server as a non-nil interface.
func TestTLSProviderIsNilWithoutAManager(t *testing.T) {
	server := &Server{}

	if server.tlsProvider() != nil {
		t.Error("tlsProvider() returned a non-nil interface with no manager")
	}
}
