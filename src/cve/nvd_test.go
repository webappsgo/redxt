package cve

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

func TestUpdateDownloadsVerifiedYearAndModifiedFeeds(t *testing.T) {
	var requests []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		name := nvdTestFeedName(r.URL.Path)
		records := []map[string]any{{"id": "CVE-" + name + "-0001", "published": "2025-01-01T00:00:00.000", "lastModified": "2025-01-02T00:00:00.000"}}
		feed, _ := json.Marshal(map[string]any{"vulnerabilities": []any{map[string]any{"cve": records[0]}}})
		if strings.HasSuffix(r.URL.Path, ".meta") {
			digest := sha256.Sum256(feed)
			_, _ = fmt.Fprintf(w, "lastModifiedDate: 2025-01-02T00:00:00.000\nsize: %d\nsha256: %s\n", len(feed), hex.EncodeToString(digest[:]))
			return
		}
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, _ = writer.Write(feed)
		_ = writer.Close()
		_, _ = w.Write(compressed.Bytes())
	}))
	defer server.Close()
	now := time.Date(2025, time.January, 3, 0, 0, 0, 0, time.UTC)
	updater := &Updater{Source: server.URL, Dir: t.TempDir(), Client: server.Client(), Now: func() time.Time { return now }, RetryPolicy: &retry.Policy{Retries: 0}}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2*((2025-2002)+2) {
		t.Fatalf("feed request count = %d, want metadata and data for each year plus modified", len(requests))
	}
	if requests[0] != "/nvdcve-2.0-2002.meta" || requests[len(requests)-2] != "/nvdcve-2.0-modified.meta" {
		t.Fatalf("feed request order starts/ends with %q / %q", requests[0], requests[len(requests)-2])
	}
	data, err := os.ReadFile(filepath.Join(updater.Dir, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\"id\""); got != 25 {
		t.Fatalf("merged feed has %d records, want 25", got)
	}
	if got := updater.HealthStatus(now); got != "ok" {
		t.Fatalf("health = %q, want ok", got)
	}
	if _, err := os.Stat(filepath.Join(updater.Dir, "feeds", feedFilename("2025"))); err != nil {
		t.Fatalf("verified year feed was not retained: %v", err)
	}
}

func TestSearchExcludingFiltersBeforePagination(t *testing.T) {
	updater := &Updater{records: map[string]json.RawMessage{
		"CVE-2025-0001": json.RawMessage(`{"id":"CVE-2025-0001","description":"remote code"}`),
		"CVE-2025-0002": json.RawMessage(`{"id":"CVE-2025-0002","description":"remote code"}`),
		"CVE-2025-0003": json.RawMessage(`{"id":"CVE-2025-0003","description":"remote code"}`),
	}, ids: []string{"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"}}
	results, total := updater.SearchExcluding("remote code", 1, 1, map[string]struct{}{"CVE-2025-0001": {}})
	if total != 2 || len(results) != 1 || !strings.Contains(string(results[0]), "CVE-2025-0003") {
		t.Fatalf("filtered page = %q, total %d; want CVE-2025-0003 from two visible records", results, total)
	}
}

func TestFailedUpdatePreservesLastGoodFiles(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "nvd.json")
	markerPath := filepath.Join(dir, ".last_updated")
	originalData := []byte(`[{"id":"CVE-2024-0001"}]`)
	originalMarker := []byte("2025-01-01T00:00:00Z\n")
	if err := os.WriteFile(dataPath, originalData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, originalMarker, 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	now := time.Date(2025, time.January, 2, 0, 0, 0, 0, time.UTC)
	updater := &Updater{Source: server.URL, Dir: dir, Client: server.Client(), Now: func() time.Time { return now }, RetryPolicy: &retry.Policy{Retries: 0}}
	if err := updater.Load(); err != nil {
		t.Fatal(err)
	}
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("expected failed NVD feed request")
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(originalData) || string(marker) != string(originalMarker) {
		t.Fatal("failed update changed last-good files")
	}
	if got := updater.HealthStatus(now); got != "degraded" {
		t.Fatalf("health = %q, want degraded", got)
	}
}

func TestMarkerFailureRollsBackNVDReplacement(t *testing.T) {
	dir := t.TempDir()
	original := []byte(`[{"id":"CVE-2024-0001"}]`)
	if err := os.WriteFile(filepath.Join(dir, "nvd.json"), original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".last_updated"), 0o750); err != nil {
		t.Fatal(err)
	}
	server := newNVDTestServer(t, func(name string) []byte {
		return []byte(fmt.Sprintf(`{"vulnerabilities":[{"cve":{"id":"CVE-%s-0001","published":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000"}}]}`, name))
	})
	defer server.Close()
	now := time.Date(2025, time.January, 3, 0, 0, 0, 0, time.UTC)
	updater := &Updater{Source: server.URL, Dir: dir, Client: server.Client(), Now: func() time.Time { return now }, RetryPolicy: &retry.Policy{Retries: 0}}
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("expected marker write to fail")
	}
	got, err := os.ReadFile(filepath.Join(dir, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("failed update replaced data with %s", got)
	}
}

func TestHealthErrorsWithoutValidDataset(t *testing.T) {
	if got := (&Updater{Dir: t.TempDir()}).HealthStatus(time.Now().UTC()); got != "error" {
		t.Fatalf("health = %q, want error", got)
	}
}

func TestNVDSourceAddressPolicy(t *testing.T) {
	for _, test := range []struct {
		address string
		public  bool
	}{{"8.8.8.8", true}, {"2001:4860:4860::8888", true}, {"127.0.0.1", false}, {"10.0.0.1", false}, {"100.64.0.1", false}, {"192.0.2.1", false}, {"2001:db8::1", false}} {
		address := netip.MustParseAddr(test.address)
		if got := isPublicAddress(address); got != test.public {
			t.Errorf("isPublicAddress(%s) = %t, want %t", address, got, test.public)
		}
	}
}

func TestRetryClassificationMatchesNVDFeedContract(t *testing.T) {
	for _, status := range []int{408, 429, 500, 501, 502, 503, 504, 524} {
		if !IsRetryable(&retry.HTTPStatusError{Status: status}) {
			t.Errorf("HTTP %d was not classified transient", status)
		}
	}
	for _, status := range []int{400, 401, 403, 404, 405, 410} {
		if IsRetryable(&retry.HTTPStatusError{Status: status}) {
			t.Errorf("HTTP %d was classified transient", status)
		}
	}
}

func newNVDTestServer(t *testing.T, body func(string) []byte) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := nvdTestFeedName(r.URL.Path)
		feed := body(name)
		if strings.HasSuffix(r.URL.Path, ".meta") {
			digest := sha256.Sum256(feed)
			_, _ = fmt.Fprintf(w, "sha256: %s\n", hex.EncodeToString(digest[:]))
			return
		}
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, _ = writer.Write(feed)
		_ = writer.Close()
		_, _ = w.Write(compressed.Bytes())
	}))
}

func nvdTestFeedName(path string) string {
	name := strings.TrimPrefix(filepath.Base(path), "nvdcve-2.0-")
	name = strings.TrimSuffix(name, ".json.gz")
	return strings.TrimSuffix(name, ".meta")
}
