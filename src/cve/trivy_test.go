package cve

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestTrivyAttemptTransportPreservesRetryAfterAndUserAgent(t *testing.T) {
	transport := &trivyAttemptTransport{inner: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(request.Header.Get("User-Agent"), "redxt/") {
			t.Errorf("User-Agent = %q", request.Header.Get("User-Agent"))
		}
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"120"}}, Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	})}
	request, err := http.NewRequest(http.MethodGet, "https://registry.example.test/v2/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	statusErr := transport.retryError()
	if statusErr == nil || statusErr.Status != http.StatusTooManyRequests || statusErr.RetryAfter != 2*time.Minute {
		t.Fatalf("captured retry error = %#v", statusErr)
	}
}

func TestInstallTrivyLayerReplacesDatabaseAndWritesFreshness(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "trivy")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	next := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	metadata, err := json.Marshal(map[string]string{"NextUpdate": next})
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gz)
	for name, body := range map[string][]byte{"trivy.db": []byte("new database"), "metadata.json": metadata} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o640, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	updater := &TrivyUpdater{Dir: dir}
	if err := updater.installLayer(bytes.NewReader(archive.Bytes())); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "trivy.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new database" {
		t.Fatalf("database = %q", got)
	}
	if _, err := os.Stat(filepath.Join(parent, "trivy.last_updated")); err != nil {
		t.Fatalf("freshness marker: %v", err)
	}
	if status := updater.HealthStatus(time.Now().UTC()); status != "ok" {
		t.Fatalf("health = %q", status)
	}
}

func TestTrivyUpdateUsesStoredNextUpdate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), []byte("db"), 0o640); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	writeMetadata := func(next time.Time) {
		t.Helper()
		data, err := json.Marshal(map[string]string{"NextUpdate": next.Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "metadata.json"), data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	writeMetadata(now.Add(time.Hour))
	if trivyNeedsUpdate(dir, now) {
		t.Fatal("future NextUpdate should skip the pull")
	}
	writeMetadata(now.Add(-time.Hour))
	if !trivyNeedsUpdate(dir, now) {
		t.Fatal("expired NextUpdate should request a pull")
	}
}

func TestInstallTrivyLayerRejectsMissingFilesWithoutReplacingDatabase(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "trivy")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	old := []byte("last good")
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), old, 0o640); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gz)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "trivy.db", Mode: 0o640, Size: 3, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (&TrivyUpdater{Dir: dir}).installLayer(bytes.NewReader(archive.Bytes())); err == nil {
		t.Fatal("expected missing metadata error")
	}
	got, err := os.ReadFile(filepath.Join(dir, "trivy.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(old) {
		t.Fatalf("database changed to %q", got)
	}
}

func TestInstallTrivyLayerRestoresLastGoodOnMarkerFailure(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "trivy")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	original := []byte("last good")
	if err := os.WriteFile(filepath.Join(dir, "trivy.db"), original, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(`{"NextUpdate":"2025-01-01T00:00:00Z"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, "trivy.last_updated"), 0o750); err != nil {
		t.Fatal(err)
	}
	next := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	metadata, err := json.Marshal(map[string]string{"NextUpdate": next})
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gz)
	for name, body := range map[string][]byte{"trivy.db": []byte("new database"), "metadata.json": metadata} {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o640, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (&TrivyUpdater{Dir: dir}).installLayer(bytes.NewReader(archive.Bytes())); err == nil {
		t.Fatal("expected marker write to fail")
	}
	got, err := os.ReadFile(filepath.Join(dir, "trivy.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("failed update replaced database with %q", got)
	}
}
