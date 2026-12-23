package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

func TestUpdatePagesAndAtomicallyStoresCVEObjects(t *testing.T) {
	var offsets []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resultsPerPage") != "2000" {
			t.Errorf("resultsPerPage = %q", r.URL.Query().Get("resultsPerPage"))
		}
		offset := r.URL.Query().Get("startIndex")
		offsets = append(offsets, offset)
		start, _ := url.QueryUnescape(offset)
		if start == "0" {
			items := make([]map[string]map[string]string, pageSize)
			for index := range items {
				items[index] = map[string]map[string]string{"cve": {"id": fmt.Sprintf("CVE-2025-%04d", index+1)}}
			}
			body, _ := json.Marshal(map[string]any{"resultsPerPage": pageSize, "startIndex": 0, "totalResults": pageSize + 1, "vulnerabilities": items})
			_, _ = w.Write(body)
			return
		}
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":2000,"totalResults":2001,"vulnerabilities":[{"cve":{"id":"CVE-2025-2001"}}]}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	updater := &Updater{Source: server.URL, Dir: dir, Client: server.Client(), Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(offsets) != 2 || offsets[0] != "0" || offsets[1] != "2000" {
		t.Fatalf("offsets = %#v", offsets)
	}
	data, err := os.ReadFile(filepath.Join(dir, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]string
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2001 || records[0]["id"] != "CVE-2025-0001" || records[2000]["id"] != "CVE-2025-2001" {
		t.Fatalf("records = %#v", records)
	}
	searchResults, total := updater.Search("CVE-2025-2001", 0, 10)
	if total != 1 || len(searchResults) != 1 {
		t.Fatalf("search returned %d of %d results, want one", len(searchResults), total)
	}
	if record, ok := updater.Lookup("CVE-2025-2001"); !ok || len(record) == 0 {
		t.Fatal("lookup did not find the CVE by identifier")
	}
	if got := updater.HealthStatus(time.Now().UTC()); got != "ok" {
		t.Fatalf("health = %q", got)
	}
}

func TestSearchExcludingFiltersBeforePagination(t *testing.T) {
	updater := &Updater{
		records: map[string]json.RawMessage{
			"CVE-2025-0001": json.RawMessage(`{"id":"CVE-2025-0001","description":"remote code"}`),
			"CVE-2025-0002": json.RawMessage(`{"id":"CVE-2025-0002","description":"remote code"}`),
			"CVE-2025-0003": json.RawMessage(`{"id":"CVE-2025-0003","description":"remote code"}`),
		},
		ids: []string{"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"},
	}
	results, total := updater.SearchExcluding("remote code", 1, 1, map[string]struct{}{"CVE-2025-0001": {}})
	if total != 2 || len(results) != 1 || !strings.Contains(string(results[0]), "CVE-2025-0003") {
		t.Fatalf("filtered page = %q, total %d; want CVE-2025-0003 from two visible records", results, total)
	}
}

func TestFailedUpdatePreservesLastGoodFiles(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "nvd.json")
	markerPath := filepath.Join(dir, "nvd.last_updated")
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
	updater := &Updater{Source: server.URL, Dir: dir, Client: server.Client(), Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Load(); err != nil {
		t.Fatal(err)
	}
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("expected failed NVD request")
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
	if got := updater.HealthStatus(time.Now().UTC()); got != "degraded" {
		t.Fatalf("health = %q", got)
	}
}

func TestMarkerFailureRollsBackNVDReplacement(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "nvd.json")
	original := []byte(`[{"id":"CVE-2024-0001"}]`)
	if err := os.WriteFile(dataPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "nvd.last_updated"), 0o750); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":2000,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-0001"}}]}`))
	}))
	defer server.Close()
	updater := &Updater{Source: server.URL, Dir: dir, Client: server.Client(), Wait: func(context.Context, time.Duration) error { return nil }}
	if err := updater.Update(context.Background()); err == nil {
		t.Fatal("expected marker write to fail")
	}
	got, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("failed update replaced data with %s", got)
	}
}

func TestHealthErrorsWithoutValidDataset(t *testing.T) {
	if got := (&Updater{Dir: t.TempDir()}).HealthStatus(time.Now().UTC()); got != "error" {
		t.Fatalf("health = %q", got)
	}
}

func TestNVDSourceAddressPolicy(t *testing.T) {
	for _, test := range []struct {
		address string
		public  bool
	}{
		{address: "8.8.8.8", public: true},
		{address: "2001:4860:4860::8888", public: true},
		{address: "127.0.0.1"},
		{address: "10.0.0.1"},
		{address: "100.64.0.1"},
		{address: "192.0.2.1"},
		{address: "2001:db8::1"},
	} {
		address := netip.MustParseAddr(test.address)
		if got := isPublicAddress(address); got != test.public {
			t.Errorf("isPublicAddress(%s) = %t, want %t", address, got, test.public)
		}
	}
}

func TestRetryClassificationMatchesNVDContract(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{name: "forbidden", status: http.StatusForbidden, body: "denied"},
		{name: "rate limited", status: http.StatusTooManyRequests, body: "slow down", want: true},
		{name: "bad gateway", status: http.StatusBadGateway, body: "unavailable", want: true},
		{name: "service unavailable", status: http.StatusServiceUnavailable, body: "unavailable", want: true},
		{name: "gateway timeout", status: http.StatusGatewayTimeout, body: "unavailable", want: true},
		{name: "request timeout", status: http.StatusRequestTimeout, body: "timeout", want: true},
		{name: "internal server error", status: http.StatusInternalServerError, body: "failed"},
		{name: "client error", status: http.StatusBadRequest, body: "invalid query"},
		{name: "invalid JSON", status: http.StatusOK, body: "not json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			updater := &Updater{Source: server.URL, Dir: t.TempDir(), Client: server.Client(), Wait: func(context.Context, time.Duration) error { return nil }, RetryPolicy: &retry.Policy{Retries: 0}}
			err := updater.Update(context.Background())
			if err == nil {
				t.Fatal("expected failed NVD update")
			}
			if got := IsRetryable(err); got != test.want {
				t.Fatalf("IsRetryable() = %t, want %t: %v", got, test.want, err)
			}
		})
	}
}
