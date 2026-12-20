package geoip

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

type warningRecorder struct {
	mu       sync.Mutex
	warnings []string
}

func (r *warningRecorder) Infof(string, ...any)  {}
func (r *warningRecorder) Errorf(string, ...any) {}
func (r *warningRecorder) Warnf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.warnings = append(r.warnings, strings.TrimSpace(format))
}

func (r *warningRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.warnings)
}

// TestLookupPrivateIPsShortCircuit checks that every private/internal
// range AI.md PART 20 lists is never looked up: Lookup must return an
// empty Result without touching the (nil, in these cases) readers.
func TestLookupPrivateIPsShortCircuit(t *testing.T) {
	cases := []struct {
		name string
		ip   string
	}{
		{"rfc1918-10", "10.1.2.3"},
		{"rfc1918-172-16", "172.16.0.1"},
		{"rfc1918-192-168", "192.168.1.1"},
		{"loopback-v4", "127.0.0.1"},
		{"loopback-v6", "::1"},
		{"link-local-v4", "169.254.1.1"},
		{"link-local-v6", "fe80::1"},
		{"rfc4193-unique-local", "fd00::1"},
		{"unspecified-v4", "0.0.0.0"},
		{"unspecified-v6", "::"},
	}

	s := &Service{cfg: config.GeoIP{}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s.Lookup(net.ParseIP(tc.ip))
			if got != (Result{}) {
				t.Fatalf("Lookup(%s) = %+v, want empty Result", tc.ip, got)
			}
		})
	}
}

// TestLookupNoReadersLoaded checks that a public IP with no readers
// loaded yet (first run, before any Refresh) resolves to an empty
// Result rather than panicking.
func TestLookupNoReadersLoaded(t *testing.T) {
	recorder := &warningRecorder{}
	s := &Service{cfg: config.GeoIP{}, log: recorder}
	got := s.Lookup(net.ParseIP("8.8.8.8"))
	if got != (Result{}) {
		t.Fatalf("Lookup with no readers = %+v, want empty Result", got)
	}
	if recorder.count() != 1 {
		t.Fatalf("warnings = %d, want one geoip_unavailable warning", recorder.count())
	}
}

// TestCountryBlockedPrecedence exercises the full AI.md PART 20
// precedence table against an already-resolved country code.
func TestCountryBlockedPrecedence(t *testing.T) {
	cases := []struct {
		name    string
		deny    []string
		allow   []string
		code    string
		blocked bool
	}{
		{"both-empty-allows-everything", nil, nil, "CN", false},
		{"deny-only-blocks-listed", []string{"CN", "RU"}, nil, "CN", true},
		{"deny-only-allows-unlisted", []string{"CN", "RU"}, nil, "US", false},
		{"deny-only-case-insensitive", []string{"cn"}, nil, "CN", true},
		{"allow-only-allows-listed", nil, []string{"US", "CA", "GB"}, "US", false},
		{"allow-only-blocks-unlisted", nil, []string{"US", "CA", "GB"}, "CN", true},
		{"both-set-allow-wins-blocks", []string{"US"}, []string{"US", "CA"}, "US", false},
		{"both-set-allow-wins-still-blocks-unlisted", []string{"CN"}, []string{"US", "CA"}, "CN", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.GeoIP{DenyCountries: tc.deny, AllowCountries: tc.allow}
			got := countryBlocked(cfg, tc.code)
			if got != tc.blocked {
				t.Fatalf("countryBlocked(deny=%v, allow=%v, %q) = %v, want %v", tc.deny, tc.allow, tc.code, got, tc.blocked)
			}
		})
	}
}

// TestBlockedFailsOpenWithoutCountryDatabase checks the two fail-open
// path AI.md PART 20 requires when the country database is unavailable.
func TestBlockedFailsOpenWithoutCountryDatabase(t *testing.T) {
	t.Run("database-not-loaded-yet", func(t *testing.T) {
		s := &Service{
			cfg: config.GeoIP{
				DenyCountries: []string{"CN"},
			},
			log: noopLogger{},
		}
		if s.Blocked(net.ParseIP("8.8.8.8")) {
			t.Fatal("Blocked() = true with country database not loaded, want fail-open false")
		}
	})

	t.Run("no-lists-configured-skips-database-check-entirely", func(t *testing.T) {
		s := &Service{cfg: config.GeoIP{}, log: noopLogger{}}
		if s.Blocked(net.ParseIP("8.8.8.8")) {
			t.Fatal("Blocked() = true with no lists configured, want false")
		}
	})
}

func TestGeoIPUnavailableWarningIsRateLimited(t *testing.T) {
	recorder := &warningRecorder{}
	s := &Service{log: recorder}
	start := time.Date(2026, time.December, 13, 12, 0, 0, 0, time.UTC)

	s.warnUnavailable(start)
	s.warnUnavailable(start.Add(59 * time.Second))
	if got := recorder.count(); got != 1 {
		t.Fatalf("warnings before one minute = %d, want 1", got)
	}
	s.warnUnavailable(start.Add(time.Minute))
	if got := recorder.count(); got != 2 {
		t.Fatalf("warnings at one minute = %d, want 2", got)
	}
}

// TestBlockedNeverBlocksPrivateIPs checks that country blocking never
// applies to private/internal addresses even when deny/allow lists are
// configured.
func TestBlockedNeverBlocksPrivateIPs(t *testing.T) {
	s := &Service{
		cfg: config.GeoIP{
			AllowCountries: []string{"US"},
		},
		log: noopLogger{},
	}
	if s.Blocked(net.ParseIP("192.168.1.1")) {
		t.Fatal("Blocked() = true for a private IP, want false")
	}
}

// TestTargetsAlwaysIncludeRequiredDatabases checks that every required
// database is downloaded regardless of legacy selection settings.
func TestTargetsAlwaysIncludeRequiredDatabases(t *testing.T) {
	s := &Service{cfg: config.GeoIP{}, urls: defaultDownloadURLs}
	targets := s.targets()
	wantFiles := []string{asnFile, countryFile, cityIPv4File, cityIPv6File}
	wantIDs := []string{"asn", "country", "city_ipv4", "city_ipv6"}
	if len(targets) != len(wantFiles) {
		t.Fatalf("targets() has %d databases, want %d", len(targets), len(wantFiles))
	}
	for i, target := range targets {
		if target.file != wantFiles[i] || target.id != wantIDs[i] || target.url == "" {
			t.Errorf("targets()[%d] = %+v", i, target)
		}
	}
}

// TestNewUsesFixedDataDir checks the caller-supplied canonical data path.
func TestNewUsesFixedDataDir(t *testing.T) {
	s := New(config.GeoIP{}, "/data/security/geoip", nil)
	if s.Dir() != "/data/security/geoip" {
		t.Fatalf("Dir() = %q, want fixed data directory", s.Dir())
	}
}

func TestNeedsRefreshWhenDatasetsAreUnavailable(t *testing.T) {
	s := New(config.GeoIP{}, t.TempDir(), nil)
	if !s.NeedsRefresh(time.Now().UTC()) {
		t.Fatal("NeedsRefresh() = false without loaded databases and markers")
	}
}

// TestAttributionConstantsAreVerbatim guards the AI.md PART 20 license
// condition: the exported constants must match the spec's exact text so
// a UI layer rendering them never drifts from what the license requires.
func TestAttributionConstantsAreVerbatim(t *testing.T) {
	if AttributionHTML != `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>` {
		t.Fatalf("AttributionHTML changed: %q", AttributionHTML)
	}
}
