package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestApplyStagedUpdateReopensAndIndependentlyVerifiesAsset(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("staged system update requires an elevated test process")
	}
	binary := []byte("official candidate binary")
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:])
	release := Release{
		TagName:     "v1.2.0",
		PublishedAt: time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC),
		Assets: []Asset{
			{Name: getBinaryName(), BrowserDownloadURL: "https://downloads.invalid/binary"},
			{Name: "sha256.txt", BrowserDownloadURL: "https://downloads.invalid/sha256.txt"},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/binary", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/sha256.txt", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(checksum + "  " + getBinaryName() + "\n"))
	})
	mux.HandleFunc("/repos/webappsgo/redxt/releases", func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode([]Release{release}); err != nil {
			t.Errorf("encode releases: %v", err)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	release.Assets[0].BrowserDownloadURL = server.URL + "/binary"
	release.Assets[1].BrowserDownloadURL = server.URL + "/sha256.txt"
	client := &Client{APIBase: server.URL, HTTPClient: server.Client()}

	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(binDir, "redxt")
	if err := os.WriteFile(currentPath, []byte("current binary"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := client.StageUpdate(context.Background(), &release, dataDir, currentPath); err != nil {
		t.Fatalf("StageUpdate() error = %v", err)
	}
	applied, err := client.ApplyStagedUpdate(context.Background(), dataDir, currentPath, "v1.1.0", "stable", int(os.Geteuid()))
	if err != nil || !applied {
		t.Fatalf("ApplyStagedUpdate() = %v, %v; want true, nil", applied, err)
	}
	got, err := os.ReadFile(currentPath)
	if err != nil || string(got) != string(binary) {
		t.Fatalf("installed candidate = %q, %v", got, err)
	}
	previous, err := os.ReadFile(PreviousBinaryPath(currentPath))
	if err != nil || string(previous) != "current binary" {
		t.Fatalf("previous binary = %q, %v", previous, err)
	}
	if _, err := ReadPendingUpdate(currentPath); err != nil {
		t.Fatalf("ReadPendingUpdate() error = %v", err)
	}
	for _, path := range []string{filepath.Join(dataDir, "update", "redxt.new"), filepath.Join(dataDir, "update", "redxt.new.sha256"), filepath.Join(dataDir, "update", "redxt.new.version")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("untrusted staged file %s remains: %v", filepath.Base(path), err)
		}
	}
}

func TestApplyStagedUpdateRejectsSymlinkedStageAndRemovesIt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("staged system update requires an elevated test process")
	}
	root := t.TempDir()
	currentPath := filepath.Join(root, "redxt")
	if err := os.WriteFile(currentPath, []byte("current binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(stageDir, "redxt.new")
	if err := os.Symlink(currentPath, stagedPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath+".version", []byte("v1.2.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	applied, err := (&Client{}).ApplyStagedUpdate(context.Background(), dataDir, currentPath, "v1.1.0", "stable", int(os.Geteuid()))
	if err == nil || applied {
		t.Fatalf("ApplyStagedUpdate() = %v, %v; want rejection", applied, err)
	}
	if _, err := os.Lstat(stagedPath); !os.IsNotExist(err) {
		t.Fatalf("symlinked staged entry remains: %v", err)
	}
	got, err := os.ReadFile(currentPath)
	if err != nil || string(got) != "current binary" {
		t.Fatalf("installed binary = %q, %v; want untouched current binary", got, err)
	}
}
