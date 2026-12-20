package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteClusterSettingsCreatesGeneratedPrivateDropIn(t *testing.T) {
	dir := t.TempDir()
	values := map[string]string{
		"server.branding.title":      `"Example"`,
		"server.seo.keywords":        `["one","two"]`,
		"web.ui.theme":               `"light"`,
		"server.cluster.prune_after": `"24h0m0s"`,
	}
	if err := WriteClusterSettings(dir, values); err != nil {
		t.Fatalf("WriteClusterSettings: %v", err)
	}
	path := filepath.Join(dir, "server.d", "cluster.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	content := string(data)
	for _, want := range []string{clusterConfigHeader, "branding:\n        title: \"Example\"", "keywords: [\"one\", \"two\"]", "theme: \"light\"", "prune_after: \"24h0m0s\""} {
		if !strings.Contains(content, want) {
			t.Errorf("generated cluster file missing %q:\n%s", want, content)
		}
	}
	fileInfo, err := os.Stat(path)
	if err != nil || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("cluster config file mode=%v, err=%v; want 0600", fileInfo, err)
	}
	dirInfo, err := os.Stat(filepath.Join(dir, "server.d"))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("cluster config directory mode=%v, err=%v; want 0700", dirInfo, err)
	}
}

func TestWriteClusterSettingsRejectsLocalKeysAndInvalidValues(t *testing.T) {
	for _, values := range []map[string]string{
		{"server.port": `80`},
		{"server.branding.title": `not-json`},
		{"server.token": `"private"`},
	} {
		if err := WriteClusterSettings(t.TempDir(), values); err == nil {
			t.Errorf("WriteClusterSettings(%v) succeeded", values)
		}
	}
}
