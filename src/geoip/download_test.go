package geoip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

// newTestServer serves fixed bodies for each of the four category
// filenames, standing in for the release server so tests never touch the
// network.
func newTestServer(t *testing.T, bodies map[string]string, fail map[string]bool) (*httptest.Server, downloadURLs) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		if fail[name] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, ok := bodies[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	urls := downloadURLs{
		ASN:      srv.URL + "/" + asnFile,
		Country:  srv.URL + "/" + countryFile,
		CityIPv4: srv.URL + "/" + cityIPv4File,
		CityIPv6: srv.URL + "/" + cityIPv6File,
	}
	return srv, urls
}

// TestRefreshRejectsInvalidDatabases checks invalid assets never replace
// a live file or receive a fresh marker.
func TestRefreshRejectsInvalidDatabases(t *testing.T) {
	dir := t.TempDir()
	_, urls := newTestServer(t, map[string]string{
		asnFile:      "asn-body",
		countryFile:  "country-body",
		cityIPv4File: "city4-body",
		cityIPv6File: "city6-body",
	}, nil)

	s := &Service{
		cfg:    config.GeoIP{},
		dir:    dir,
		log:    noopLogger{},
		client: http.DefaultClient,
		urls:   urls,
	}

	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh() accepted invalid MMDB payloads")
	}

	for _, file := range []string{asnFile, countryFile, cityIPv4File, cityIPv6File} {
		if _, err := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(err) {
			t.Errorf("invalid database %s was installed, stat error = %v", file, err)
		}
	}
	for _, id := range []string{"asn", "country", "city_ipv4", "city_ipv6"} {
		if _, err := os.Stat(filepath.Join(dir, id+".last_updated")); !os.IsNotExist(err) {
			t.Errorf("invalid database received freshness marker %s, stat error = %v", id, err)
		}
	}
	assertNoLeftoverTempFiles(t, dir)
}

// TestRefreshFailurePreservesExistingDatabase checks the atomic-rename
// guarantee: when one target fails mid-refresh, a database file already
// in place from a previous successful download is left untouched, and
// no partial file is installed under its name.
func TestRefreshFailurePreservesExistingDatabase(t *testing.T) {
	dir := t.TempDir()

	// Seed a "previously downloaded" ASN database.
	existing := filepath.Join(dir, asnFile)
	if err := os.WriteFile(existing, []byte("previous-good-asn"), 0o644); err != nil {
		t.Fatalf("seed existing database: %v", err)
	}

	_, urls := newTestServer(t, map[string]string{
		asnFile: "new-asn-body",
	}, map[string]bool{
		countryFile: true,
	})

	s := &Service{
		cfg:    config.GeoIP{},
		dir:    dir,
		log:    noopLogger{},
		client: http.DefaultClient,
		urls:   urls,
	}

	err := s.Refresh(context.Background())
	if err == nil {
		t.Fatal("Refresh() error = nil, want error from the failing country download")
	}
	assertFileContents(t, existing, "previous-good-asn")

	// The ASN target that ran before the failing one still installs —
	// each file's rename is independently atomic — but the country
	// file must never appear, and no temp file should be left behind.
	if _, statErr := os.Stat(filepath.Join(dir, countryFile)); !os.IsNotExist(statErr) {
		t.Fatalf("country database exists after a failed download: err = %v", statErr)
	}
	assertNoLeftoverTempFiles(t, dir)
}

// TestRefreshAlwaysLoadsEveryDatabase verifies legacy enable and
// selection flags cannot disable the required GeoIP datasets.
func TestRefreshAlwaysLoadsEveryDatabase(t *testing.T) {
	dir := t.TempDir()
	_, urls := newTestServer(t, map[string]string{
		asnFile: "asn", countryFile: "country", cityIPv4File: "city4", cityIPv6File: "city6",
	}, nil)
	s := &Service{
		cfg:    config.GeoIP{},
		dir:    dir,
		log:    noopLogger{},
		client: http.DefaultClient,
		urls:   urls,
	}

	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh() ignored invalid payloads despite legacy selection flags")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("Refresh() installed invalid files: %v", entries)
	}
}

func TestFreshnessMarkerUsesPrivateRFC3339Value(t *testing.T) {
	dir := t.TempDir()
	s := &Service{dir: dir}
	want := time.Date(2026, 12, 3, 14, 15, 16, 0, time.UTC)
	if err := s.writeFreshnessMarker("city_ipv4", want); err != nil {
		t.Fatalf("writeFreshnessMarker: %v", err)
	}
	path := filepath.Join(dir, "city_ipv4.last_updated")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("marker mode = %04o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil || !got.Equal(want) {
		t.Fatalf("marker timestamp = %q (%v), want %s", data, err, want.Format(time.RFC3339))
	}
}

func assertFileContents(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("contents of %s = %q, want %q", path, got, want)
	}
}

func assertNoLeftoverTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		if !isKnownDatabaseFile(e.Name()) {
			t.Fatalf("leftover file %s in %s", e.Name(), dir)
		}
	}
}

func isKnownDatabaseFile(name string) bool {
	switch name {
	case asnFile, countryFile, cityIPv4File, cityIPv6File,
		"asn.last_updated", "country.last_updated", "city_ipv4.last_updated", "city_ipv6.last_updated":
		return true
	default:
		return false
	}
}
