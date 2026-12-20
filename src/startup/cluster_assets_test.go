package startup

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

func TestClusterAssetEncodingAndApplication(t *testing.T) {
	dataDir := t.TempDir()
	content := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>cluster</title></svg>`)
	value, err := encodeClusterAsset(content)
	if err != nil {
		t.Fatalf("encodeClusterAsset: %v", err)
	}
	var encoded string
	if err := json.Unmarshal([]byte(value), &encoded); err != nil || encoded != base64.StdEncoding.EncodeToString(content) {
		t.Fatalf("encoded value = %q, err=%v", value, err)
	}
	decoded, tombstone, err := decodeClusterAsset(value)
	if err != nil || tombstone || string(decoded) != string(content) {
		t.Fatalf("decodeClusterAsset = (%q, %v, %v)", decoded, tombstone, err)
	}

	s := &Server{Paths: paths.Paths{Data: dataDir}}
	snapshot := database.ClusterConfigSnapshot{Entries: []database.ClusterConfigEntry{
		{Key: "assets.brand.svg", Value: value},
	}}
	if err := s.applyClusterAssets(snapshot); err != nil {
		t.Fatalf("applyClusterAssets: %v", err)
	}
	path := filepath.Join(dataDir, "assets", "brand.svg")
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(content) {
		t.Fatalf("mirrored asset = %q, err=%v", got, err)
	}
	if err := s.applyClusterAssets(database.ClusterConfigSnapshot{Entries: []database.ClusterConfigEntry{
		{Key: "assets.brand.svg", Value: "null"},
	}}); err != nil {
		t.Fatalf("apply tombstone: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("asset remains after tombstone: %v", err)
	}
}

func TestApplyClusterAssetsHonorsOperatorManagedFileSymlink(t *testing.T) {
	dataDir := t.TempDir()
	targetDir := t.TempDir()
	if err := os.Symlink(targetDir, filepath.Join(dataDir, "assets")); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	content := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>managed</title></svg>`)
	target := filepath.Join(targetDir, "brand.svg")
	if err := os.WriteFile(target, content, 0o600); err != nil {
		t.Fatalf("Write managed asset: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(targetDir, "linked.svg")); err != nil {
		t.Skipf("file symlinks are unavailable: %v", err)
	}
	dataDirLink := filepath.Join(dataDir, "assets", "linked.svg")
	s := &Server{Paths: paths.Paths{Data: dataDir}}
	matching, err := encodeClusterAsset(content)
	if err != nil {
		t.Fatalf("encode matching content: %v", err)
	}
	if err := s.applyClusterAssets(database.ClusterConfigSnapshot{Entries: []database.ClusterConfigEntry{{Key: "assets.linked.svg", Value: matching}}}); err != nil {
		t.Fatalf("apply matching operator symlink: %v", err)
	}
	different, err := encodeClusterAsset([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>different</title></svg>`))
	if err != nil {
		t.Fatalf("encode different content: %v", err)
	}
	if err := s.applyClusterAssets(database.ClusterConfigSnapshot{Entries: []database.ClusterConfigEntry{{Key: "assets.linked.svg", Value: different}}}); err == nil {
		t.Fatal("cluster sync overwrote an operator-managed symlink target")
	}
	if err := s.applyClusterAssets(database.ClusterConfigSnapshot{Entries: []database.ClusterConfigEntry{{Key: "assets.linked.svg", Value: "null"}}}); err == nil {
		t.Fatal("cluster tombstone removed an operator-managed symlink")
	}
	got, err := os.ReadFile(dataDirLink)
	if err != nil || string(got) != string(content) {
		t.Fatalf("operator target=%q err=%v, want original content", got, err)
	}
}
