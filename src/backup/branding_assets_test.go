package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupAndRestoreUseDataDirectoryForBrandAssets(t *testing.T) {
	p := newTestPaths(t)
	assetDir := filepath.Join(p.Data, "assets")
	if err := os.Mkdir(assetDir, 0o700); err != nil {
		t.Fatalf("Mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "brand.svg"), []byte("<svg></svg>"), 0o600); err != nil {
		t.Fatalf("write asset: %v", err)
	}
	entries, contents, err := collectEntries(p, CollectOptions{})
	if err != nil {
		t.Fatalf("collectEntries: %v", err)
	}
	found := false
	for _, entry := range entries {
		if entry.Name == "assets/brand.svg" {
			found = string(entry.Data) == "<svg></svg>" && entry.Mode == 0o600
		}
	}
	if !found {
		t.Fatalf("backup did not collect the private data asset: %+v", entries)
	}
	if !containsString(contents, "assets/") {
		t.Fatalf("backup contents omit assets/: %v", contents)
	}
	service := &Service{Paths: p}
	if got, want := service.restoreDestination("assets/brand.svg"), filepath.Join(p.Data, "assets", "brand.svg"); got != want {
		t.Fatalf("restore destination = %q, want %q", got, want)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
