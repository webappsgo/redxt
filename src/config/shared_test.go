package config

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestSharedValuesIncludesSharedLeavesAndExcludesNodeLocalSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Branding.Title = "Example"
	cfg.Server.Port = 8123
	cfg.Server.Database.Host = "db.internal"
	cfg.Server.Database.Password = "not-shared"
	cfg.Server.Security.EncryptionKey = "not-shared-either"
	cfg.Server.Cluster.PruneAfter = ClusterPruneDuration(24 * 60 * 60 * 1e9)
	cfg.Server.Cluster.Enabled = true
	cfg.Server.Cluster.NodeID = "node-1"
	cfg.Server.Cluster.DisplayName = "Primary"
	cfg.Server.Cluster.PublicURL = "https://primary.example.test"
	cfg.Server.SEO.Keywords = []string{"one", "two"}
	cfg.Server.SEO.MetaTags = map[string]string{"application-name": "Example"}

	values, err := cfg.SharedValues()
	if err != nil {
		t.Fatalf("SharedValues: %v", err)
	}
	if values["server.branding.title"] != `"Example"` {
		t.Errorf("branding title JSON = %q", values["server.branding.title"])
	}
	if values["server.cluster.prune_after"] != `"24h0m0s"` {
		t.Errorf("cluster prune duration JSON = %q", values["server.cluster.prune_after"])
	}
	if values["server.seo.keywords"] != `["one","two"]` {
		t.Errorf("keyword list was not kept as one JSON leaf: %q", values["server.seo.keywords"])
	}
	var meta map[string]string
	if err := json.Unmarshal([]byte(values["server.seo.meta_tags"]), &meta); err != nil || meta["application-name"] != "Example" {
		t.Errorf("meta_tags JSON = %q, err %v", values["server.seo.meta_tags"], err)
	}
	for _, key := range []string{
		"server.port", "server.database.host", "server.database.password", "server.security.encryption_key",
		"server.cluster.enabled", "server.cluster.node_id", "server.cluster.display_name", "server.cluster.public_url",
	} {
		if _, ok := values[key]; ok {
			t.Errorf("node-local or secret key %q was included", key)
		}
	}
	for _, path := range []string{
		"server.database.host", "server.cache.type", "server.ssl.lets_encrypt.enabled",
		"server.trusted_proxies.items", "server.cluster.node_id", "server.cluster.display_name",
		"server.cluster.public_url", "server.cluster.enabled", "server.cluster.future_identity",
	} {
		if isSharedConfigPath(path) {
			t.Errorf("node-local descendant %q was classified as shared", path)
		}
	}
	if !isSharedConfigPath("server.cluster.prune_after") {
		t.Error("server.cluster.prune_after was classified as node-local")
	}
}

func TestSaveWritesSharedSettingsThroughRevisionCheckedClusterWriter(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  branding:\n    title: Before\n"), 0o600); err != nil {
		t.Fatalf("write source config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.SetClusterConfigWriter(func(key, value, actor string, revision int64) (int64, error) {
		if key != "server.branding.title" || value != `"After"` || actor != "admin" || revision != 4 {
			t.Fatalf("cluster write = (%q, %q, %q, %d)", key, value, actor, revision)
		}
		return revision + 1, nil
	}, map[string]int64{"server.branding.title": 4})
	cfg.Server.Branding.Title = "After"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	stored, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read source config: %v", err)
	}
	if strings.Contains(string(stored), "title: After") {
		t.Fatalf("shared setting was written to node-local config:\n%s", stored)
	}
}

func TestSaveReturnsClusterRevisionConflictsWithoutWritingLocalFile(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  branding:\n    title: Before\n"), 0o600); err != nil {
		t.Fatalf("write source config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	conflict := errors.New("stale revision")
	cfg.SetClusterConfigWriter(func(string, string, string, int64) (int64, error) {
		return 0, conflict
	}, map[string]int64{"server.branding.title": 1})
	cfg.Server.Branding.Title = "After"
	if err := cfg.Save(); !errors.Is(err, conflict) {
		t.Fatalf("Save error = %v, want conflict", err)
	}
	stored, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read source config: %v", err)
	}
	if !strings.Contains(string(stored), "title: Before") {
		t.Fatalf("conflicted shared setting changed local config:\n%s", stored)
	}
}

func TestPreserveRestartRequiredKeepsRunningListenerSettings(t *testing.T) {
	active := DefaultConfig()
	active.Server.Port = 64100
	active.Server.Branding.Title = "Live title"
	candidate := DefaultConfig()
	candidate.Server.Port = 64200
	candidate.Server.Branding.Title = "Updated title"

	reasons, err := candidate.PreserveRestartRequired(active)
	if err != nil {
		t.Fatalf("PreserveRestartRequired: %v", err)
	}
	if candidate.Server.Port != active.Server.Port {
		t.Errorf("active port = %d, want %d", candidate.Server.Port, active.Server.Port)
	}
	if candidate.Server.Branding.Title != "Updated title" {
		t.Errorf("hot branding change = %q, want Updated title", candidate.Server.Branding.Title)
	}
	if len(reasons) != 1 || reasons[0] != "server.port" {
		t.Errorf("restart reasons = %v, want [server.port]", reasons)
	}
	if got := candidate.PendingRestartSettings(); len(got) != 1 || got[0] != "server.port" {
		t.Errorf("pending restart settings = %v, want [server.port]", got)
	}
}

func TestRestartRequiredSettingMatchesSmartConfigReloadCatalogue(t *testing.T) {
	for _, path := range []string{
		"server.port", "server.address", "server.daemonize", "server.pidfile",
		"server.database.driver", "server.ssl.enabled", "config.dir", "data.dir",
		"cache.dir", "log.dir", "backup.dir",
	} {
		if !restartRequiredSetting(path) {
			t.Errorf("restartRequiredSetting(%q) = false, want true", path)
		}
	}
	for _, path := range []string{"server.branding.title", "server.ssl.letsencrypt.enabled", "server.cache.type"} {
		if restartRequiredSetting(path) {
			t.Errorf("restartRequiredSetting(%q) = true, want false", path)
		}
	}
}

func TestPreserveRestartRequiredKeepsRunningConfigDirectory(t *testing.T) {
	active := DefaultConfig()
	active.ConfigPath.Dir = "/etc/redxt"
	candidate := DefaultConfig()
	candidate.ConfigPath.Dir = "/tmp/redxt-config"

	reasons, err := candidate.PreserveRestartRequired(active)
	if err != nil {
		t.Fatalf("PreserveRestartRequired: %v", err)
	}
	if candidate.ConfigPath.Dir != active.ConfigPath.Dir {
		t.Fatalf("active config directory = %q, want %q", candidate.ConfigPath.Dir, active.ConfigPath.Dir)
	}
	if len(reasons) != 1 || reasons[0] != "config.dir" {
		t.Fatalf("restart reasons = %v, want [config.dir]", reasons)
	}
}

func TestPreserveRestartRequiredKeepsRunningApplicationDirectories(t *testing.T) {
	active := DefaultConfig()
	active.Data.Dir = "/srv/redxt/data"
	active.CachePath.Dir = "/srv/redxt/cache"
	active.LogPath.Dir = "/srv/redxt/log"
	active.BackupPath.Dir = "/srv/redxt/backup"
	candidate := DefaultConfig()
	candidate.Data.Dir = "/tmp/redxt-data"
	candidate.CachePath.Dir = "/tmp/redxt-cache"
	candidate.LogPath.Dir = "/tmp/redxt-log"
	candidate.BackupPath.Dir = "/tmp/redxt-backup"

	reasons, err := candidate.PreserveRestartRequired(active)
	if err != nil {
		t.Fatalf("PreserveRestartRequired: %v", err)
	}
	want := []string{"backup.dir", "cache.dir", "data.dir", "log.dir"}
	if !reflect.DeepEqual(reasons, want) {
		t.Fatalf("restart reasons = %v, want %v", reasons, want)
	}
	if candidate.Data.Dir != active.Data.Dir || candidate.CachePath.Dir != active.CachePath.Dir || candidate.LogPath.Dir != active.LogPath.Dir || candidate.BackupPath.Dir != active.BackupPath.Dir {
		t.Fatalf("active directories changed before restart: data=%q cache=%q log=%q backup=%q", candidate.Data.Dir, candidate.CachePath.Dir, candidate.LogPath.Dir, candidate.BackupPath.Dir)
	}
}

func TestSharedValuesExcludesApplicationDirectories(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Data.Dir = "/srv/redxt/data"
	cfg.CachePath.Dir = "/srv/redxt/cache"
	cfg.LogPath.Dir = "/srv/redxt/log"
	cfg.BackupPath.Dir = "/srv/redxt/backup"
	values, err := cfg.SharedValues()
	if err != nil {
		t.Fatalf("SharedValues: %v", err)
	}
	for _, key := range []string{"data.dir", "cache.dir", "log.dir", "backup.dir"} {
		if _, ok := values[key]; ok {
			t.Errorf("node-local setting %s was shared", key)
		}
	}
}

func TestSavePersistsRestartRequiredValueButKeepsActiveValueUntilRestart(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 64100\n"), 0o600); err != nil {
		t.Fatalf("write source config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.EnableRestartDeferral()
	cfg.Server.Port = 64200
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if cfg.Server.Port != 64100 {
		t.Fatalf("active port = %d, want 64100 until restart", cfg.Server.Port)
	}
	if got := cfg.PendingRestartSettings(); len(got) != 1 || got[0] != "server.port" {
		t.Fatalf("pending restart settings = %v, want [server.port]", got)
	}
	stored, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read source config: %v", err)
	}
	if !strings.Contains(string(stored), "port: 64200") {
		t.Fatalf("restart-required port was not persisted:\n%s", stored)
	}
}
