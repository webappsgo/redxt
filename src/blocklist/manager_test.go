package blocklist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagerBlockedTodayUsesBoundedRollingWindow(t *testing.T) {
	manager, err := NewManager(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	now := time.Unix(2_000_000_000, 0).UTC()
	manager.now = func() time.Time { return now }
	manager.RecordBlocked()
	manager.RecordBlocked()
	if got := manager.BlockedToday(); got != 2 {
		t.Fatalf("BlockedToday() = %d, want 2", got)
	}
	now = now.Add(time.Duration(blockedWindowSeconds+1) * time.Second)
	if got := manager.BlockedToday(); got != 0 {
		t.Fatalf("BlockedToday() after window = %d, want 0", got)
	}
}

func TestManagerRejectsNonPublicSourceDestinations(t *testing.T) {
	transport, ok := publicHTTPClient().Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("public blocklist transport must not use an environment proxy")
	}
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.2", "100.64.0.1", "::1", "fe80::1"} {
		parsed, err := netip.ParseAddr(address)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", address, err)
		}
		if !unsafeSourceAddress(parsed) {
			t.Errorf("unsafeSourceAddress(%q) = false", address)
		}
	}
	if unsafeSourceAddress(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("unsafeSourceAddress(8.8.8.8) = true")
	}
	manager, err := NewManager(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer server.Close()
	source := Source{ID: "private_feed", Type: TypeIP, URL: server.URL, Format: FormatPlain, Enabled: true}
	if _, err := manager.Update(context.Background(), source, true); err == nil {
		t.Fatal("Update() accepted a loopback source URL")
	}
}

func TestRetiredSourceRemainsActiveAcrossRestart(t *testing.T) {
	dataDir := t.TempDir()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer server.Close()
	manager, err := NewManager(dataDir, server.Client(), nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	source := Source{ID: "retired_feed", Type: TypeIP, URL: "https://feeds.example.test/list", Format: FormatPlain, Enabled: true}
	source.URL = server.URL
	if _, err := manager.Update(context.Background(), source, true); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if err := manager.RetireSource(source.ID); err != nil {
		t.Fatalf("RetireSource() error = %v", err)
	}
	if got := manager.Load(nil); !got.MatchIP("203.0.113.7") {
		t.Fatal("retired source stopped matching after configuration reload")
	}
	restarted, err := NewManager(dataDir, nil, nil)
	if err != nil {
		t.Fatalf("NewManager(restarted) error = %v", err)
	}
	if got := restarted.Load(nil); !got.MatchIP("203.0.113.7") {
		t.Fatal("retired source stopped matching after process restart")
	}
}

func TestManagerUpdateKeepsLastGoodSourceOnInvalidRefresh(t *testing.T) {
	var body atomic.Value
	body.Store("203.0.113.0/24\n")
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer server.Close()
	manager, err := NewManager(t.TempDir(), server.Client(), nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	source := Source{ID: "operator_feed", Type: TypeIP, Format: FormatCIDR, URL: server.URL, Enabled: true}

	status, err := manager.Update(context.Background(), source, false)
	if err != nil {
		t.Fatalf("first Update() error = %v", err)
	}
	if !status.Loaded || status.Stale || status.EntryCount != 1 || status.LastUpdate.IsZero() {
		t.Fatalf("first status = %#v", status)
	}
	if !manager.Current().MatchIP("203.0.113.10") {
		t.Fatal("newly loaded source did not match")
	}
	path := filepath.Join(manager.directory, source.ID+".txt")
	previous, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(source): %v", err)
	}
	marker, err := os.ReadFile(filepath.Join(manager.directory, source.ID+".last_updated"))
	if err != nil || len(marker) == 0 {
		t.Fatalf("freshness marker = %q, error = %v", marker, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(source): %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("source mode = %v, want 0600", info.Mode().Perm())
	}

	body.Store("no-valid-rules\n")
	if _, err := manager.Update(context.Background(), source, true); err == nil {
		t.Fatal("invalid refresh succeeded")
	}
	current := manager.Current()
	if !current.MatchIP("203.0.113.10") || current.MatchIP("198.51.100.1") {
		t.Fatal("failed refresh replaced the in-memory last-good matcher")
	}
	installed, err := os.ReadFile(path)
	if err != nil || string(installed) != string(previous) {
		t.Fatalf("failed refresh changed the source file: %q, error = %v", installed, err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests = %d, want 2", got)
	}
	if _, err := manager.Update(context.Background(), source, false); err == nil || !strings.Contains(err.Error(), "throttled") {
		t.Fatalf("immediate retry error = %v, want throttle", err)
	}
	manager.now = func() time.Time { return status.LastUpdate.Add(SourceMaxAge + time.Second) }
	manager.Load([]Source{source})
	stale := manager.Current().Status()
	if len(stale) != 1 || !stale[0].Loaded || !stale[0].Stale || !manager.Current().MatchIP("203.0.113.10") {
		t.Fatalf("stale last-good state = %#v", stale)
	}
	disabled := source
	disabled.Enabled = false
	if _, err := manager.Update(context.Background(), disabled, false); err != nil {
		t.Fatalf("disable source: %v", err)
	}
	if manager.Current().MatchIP("203.0.113.10") {
		t.Fatal("disabled source remained active")
	}
}

func TestManagerTreatsGoneSourcesAsPermanentAndWarnsOncePerDay(t *testing.T) {
	var statusCode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if code := int(statusCode.Load()); code != 0 && code != http.StatusOK {
			http.Error(w, http.StatusText(code), code)
			return
		}
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer server.Close()
	manager, err := NewManager(t.TempDir(), server.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 4, 10, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return now }
	source := Source{ID: "gone_feed", Type: TypeIP, Format: FormatPlain, URL: server.URL, Enabled: true}
	if _, err := manager.Update(context.Background(), source, true); err != nil {
		t.Fatalf("initial Update() error = %v", err)
	}
	var warnings []int
	manager.SetSourceGoneWarning(func(got Source, code int) {
		if got.ID != source.ID || got.URL != source.URL {
			t.Errorf("warning source = %#v", got)
		}
		warnings = append(warnings, code)
	})
	for _, code := range []int{http.StatusNotFound, http.StatusNotFound, http.StatusGone} {
		statusCode.Store(int32(code))
		status, err := manager.Update(context.Background(), source, true)
		if err == nil || status.LastError != "gone" {
			t.Fatalf("Update() = %#v, %v; want permanent gone status", status, err)
		}
		if !manager.Current().MatchIP("203.0.113.7") {
			t.Fatal("gone source replaced the last-good matcher")
		}
	}
	if len(warnings) != 1 || warnings[0] != http.StatusNotFound {
		t.Fatalf("same-day warnings = %v, want one 404 warning", warnings)
	}
	now = now.Add(24 * time.Hour)
	_, _ = manager.Update(context.Background(), source, true)
	if len(warnings) != 2 || warnings[1] != http.StatusGone {
		t.Fatalf("next-day warnings = %v, want one 410 warning", warnings)
	}
}

func TestSourceRedactedURLMasksEveryCredentialValue(t *testing.T) {
	source := Source{URL: "https://user:password@feeds.example.test/list?token=secret&format=plain&token=again#fragment-secret"}
	got := source.RedactedURL()
	for _, secret := range []string{"user", "password", "secret", "again", "fragment-secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("RedactedURL() leaked %q: %s", secret, got)
		}
	}
	for _, want := range []string{"xxxxx@feeds.example.test", "format=xxxxx", "token=xxxxx", "#xxxxx"} {
		if !strings.Contains(got, want) {
			t.Errorf("RedactedURL() = %q, want it to contain %q", got, want)
		}
	}
}

func TestBuiltinSourceURL(t *testing.T) {
	source := BuiltinSource()
	client := &http.Client{Timeout: 10 * time.Second}
	request, err := http.NewRequest(http.MethodHead, source.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			t.Skipf("network unavailable while checking source %s (%s): %v", source.ID, source.URL, err)
		}
		t.Fatalf("check source %s (%s): %v", source.ID, source.URL, err)
	}
	if response.StatusCode == http.StatusMethodNotAllowed || response.StatusCode == http.StatusNotImplemented {
		_ = response.Body.Close()
		request, err = http.NewRequest(http.MethodGet, source.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Range", "bytes=0-63")
		response, err = client.Do(request)
		if err != nil {
			t.Skipf("network unavailable while checking source %s (%s): %v", source.ID, source.URL, err)
		}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
		t.Fatalf("source %s (%s) is gone: HTTP %d", source.ID, source.URL, response.StatusCode)
	}
}

func TestManagerHostsSourceSurvivesReload(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7 dns.example alias.example\n"))
	}))
	defer server.Close()
	manager, err := NewManager(t.TempDir(), server.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	source := Source{ID: "hosts_feed", Type: TypeIP, Format: FormatHosts, URL: server.URL, Enabled: true}
	if _, err := manager.Update(context.Background(), source, true); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	manager.Load([]Source{source})
	if !manager.Current().MatchIP("203.0.113.7") {
		t.Fatal("hosts entry stopped matching after reload")
	}
}

func TestManagerRejectsHTTPSDowngradeRedirect(t *testing.T) {
	var insecureRequests atomic.Int32
	insecure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		insecureRequests.Add(1)
		_, _ = w.Write([]byte("203.0.113.1\n"))
	}))
	defer insecure.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, insecure.URL, http.StatusFound)
	}))
	defer redirect.Close()
	manager, err := NewManager(t.TempDir(), redirect.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	source := Source{ID: "redirected", Type: TypeIP, URL: redirect.URL, Enabled: true}
	if _, err := manager.Update(context.Background(), source, true); err == nil {
		t.Fatal("HTTPS downgrade redirect succeeded")
	}
	if insecureRequests.Load() != 0 {
		t.Fatal("HTTP redirect target was contacted")
	}
}

func TestManagerRejectsInvalidSourceSettings(t *testing.T) {
	manager, err := NewManager(t.TempDir(), nil, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []Source{
		{ID: "Bad_ID", Type: TypeIP, URL: "https://example.com/list", Enabled: true},
		{ID: "plain", Type: TypeDomain, Format: FormatHosts, URL: "https://example.com/list", Enabled: true},
		{ID: "http", Type: TypeIP, URL: "http://example.com/list", Enabled: true},
		{ID: BuiltinID, Type: TypeIP, URL: "https://example.com/other", Enabled: true},
	} {
		if _, err := manager.Update(context.Background(), source, true); err == nil {
			t.Errorf("Update(%#v) unexpectedly succeeded", source)
		}
	}
	if got := SourceMaxAge; got != 72*time.Hour {
		t.Fatalf("SourceMaxAge = %v, want 72h", got)
	}
}
