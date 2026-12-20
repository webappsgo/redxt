package startup

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestConfigFilesFingerprintTracksWatchedPaths(t *testing.T) {
	root := t.TempDir()
	p := paths.Paths{
		Config:     filepath.Join(root, "config"),
		ConfigFile: filepath.Join(root, "config", "server.yml"),
		Data:       filepath.Join(root, "data"),
	}
	if err := os.MkdirAll(filepath.Join(p.Config, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p.Data, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ConfigFile, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := configFilesFingerprint(p)
	if err != nil {
		t.Fatalf("initial fingerprint: %v", err)
	}
	dropIn := filepath.Join(p.Config, "server.d", "10-test.yml")
	if err := os.WriteFile(dropIn, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, err := configFilesFingerprint(p)
	if err != nil || added == initial {
		t.Fatalf("drop-in addition fingerprint = %x, err=%v; want change", added, err)
	}
	asset := filepath.Join(p.Data, "assets", "brand.svg")
	if err := os.WriteFile(asset, []byte("<svg/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	withAsset, err := configFilesFingerprint(p)
	if err != nil || withAsset == added {
		t.Fatalf("asset addition fingerprint = %x, err=%v; want change", withAsset, err)
	}
	if err := os.Remove(asset); err != nil {
		t.Fatal(err)
	}
	withoutAsset, err := configFilesFingerprint(p)
	if err != nil || withoutAsset != added {
		t.Fatalf("asset removal fingerprint = %x, err=%v; want prior fingerprint %x", withoutAsset, err, added)
	}
	nestedDir := filepath.Join(p.Data, "assets", "nested")
	if err := os.Mkdir(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedDir, "manifest"), []byte("updated"), 0o600); err != nil {
		t.Fatal(err)
	}
	nestedAsset, err := configFilesFingerprint(p)
	if err != nil || nestedAsset == added {
		t.Fatalf("nested asset fingerprint = %x, err=%v; want change", nestedAsset, err)
	}
}

func TestConfigFilesFingerprintTracksLegacyDropInsOnlyAsFallback(t *testing.T) {
	configDir := t.TempDir()
	p := paths.Paths{
		Config:     configDir,
		ConfigFile: filepath.Join(configDir, "server.yml"),
		Data:       filepath.Join(configDir, "data"),
	}
	if err := os.WriteFile(p.ConfigFile, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := configFilesFingerprint(p)
	if err != nil {
		t.Fatalf("initial fingerprint: %v", err)
	}
	legacyDir := filepath.Join(configDir, "yaml.d")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyFile := filepath.Join(legacyDir, "branding.yml")
	if err := os.WriteFile(legacyFile, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fallback, err := configFilesFingerprint(p)
	if err != nil || fallback == initial {
		t.Fatalf("legacy fallback fingerprint = %x, err=%v; want change", fallback, err)
	}
	if err := os.WriteFile(legacyFile, []byte("server:\n  branding:\n    title: updated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	updated, err := configFilesFingerprint(p)
	if err != nil || updated == fallback {
		t.Fatalf("legacy update fingerprint = %x, err=%v; want change", updated, err)
	}
	serverDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(serverDir, 0o700); err != nil {
		t.Fatal(err)
	}
	withServerDir, err := configFilesFingerprint(p)
	if err != nil || withServerDir == updated {
		t.Fatalf("server.d selection fingerprint = %x, err=%v; want change", withServerDir, err)
	}
	if err := os.WriteFile(legacyFile, []byte("server:\n  branding:\n    title: ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ignoredLegacy, err := configFilesFingerprint(p)
	if err != nil || ignoredLegacy != withServerDir {
		t.Fatalf("ignored yaml.d fingerprint = %x, err=%v; want unchanged %x", ignoredLegacy, err, withServerDir)
	}
}

func TestReloadConfigFilesKeepsLastGoodConfigOnParseError(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  branding:\n    title: watcher-value\n  public_origin: http://localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Paths:  paths.Paths{Config: configDir, ConfigFile: configFile, Data: dataDir},
		Config: config.DefaultConfig(),
		URLVars: urlvars.New(urlvars.Options{
			Domain: "example.com", PublicOrigin: "https://old.example.com", SkipPublicIPDetection: true,
		}),
	}
	if err := s.reloadConfigFromFiles(); err != nil {
		t.Fatalf("reload valid config: %v", err)
	}
	if s.Config.Server.Branding.Title != "watcher-value" {
		t.Fatal("valid config value was not applied")
	}
	if proto, _, _ := s.URLVars.URLVars(nil); proto != "http" {
		t.Fatalf("no-request scheme after config reload = %q, want http", proto)
	}
	if err := os.WriteFile(configFile, []byte("server: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadConfigFromFiles(); err == nil {
		t.Fatal("reload malformed config succeeded")
	}
	if s.Config.Server.Branding.Title != "watcher-value" {
		t.Fatal("malformed config replaced the last good active value")
	}
}

func TestReloadConfigFilesAppliesTFTPAccessPolicyToLiveListener(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	contents := "server:\n  public_origin: http://localhost\ntftp:\n  enabled: true\n  access_cidrs:\n    - 127.0.0.0/8\n"
	if err := os.WriteFile(configFile, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	configPaths := paths.Paths{Config: configDir, ConfigFile: configFile, Data: dataDir}
	loaded, err := config.Load(configPaths)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	assetDir := filepath.Join(dataDir, "tftp", "assets")
	if err := os.MkdirAll(assetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	assets, err := tftpservice.OpenAssetRoot(assetDir)
	if err != nil {
		t.Fatalf("open TFTP asset root: %v", err)
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = assets.Close()
		t.Fatalf("listen for TFTP: %v", err)
	}
	policy, err := tftpservice.ParseSourcePolicy(loaded.TFTP.AccessCIDRs)
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		t.Fatalf("parse initial TFTP policy: %v", err)
	}
	service, err := tftpservice.Start(context.Background(), listener, &tftpservice.Server{Assets: assets, Policy: policy})
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		t.Fatalf("start TFTP listener: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Shutdown(); err != nil {
			t.Errorf("stop TFTP listener: %v", err)
		}
	})
	s := &Server{Paths: configPaths, Config: loaded, TFTP: service}
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("dial TFTP listener: %v", err)
	}
	defer func() { _ = client.Close() }()
	request := []byte{0, 1, 'm', 'i', 's', 's', 'i', 'n', 'g', 0, 'o', 'c', 't', 'e', 't', 0}
	readResponse := func(wantAllowed bool) {
		t.Helper()
		if err := client.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.WriteToUDP(request, listener.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("send TFTP request: %v", err)
		}
		response := make([]byte, 64)
		_, _, err := client.ReadFromUDP(response)
		if wantAllowed {
			if err != nil {
				t.Fatalf("allowed TFTP request received no response: %v", err)
			}
			if len(response) < 4 || binary.BigEndian.Uint16(response[:2]) != 5 {
				t.Fatalf("allowed TFTP request response = %v, want file-not-found ERROR", response)
			}
			return
		}
		var networkErr net.Error
		if !errors.As(err, &networkErr) || !networkErr.Timeout() {
			t.Fatalf("denied TFTP request error = %v, want response timeout", err)
		}
	}
	readResponse(true)
	contents = "server:\n  public_origin: http://localhost\ntftp:\n  enabled: true\n  access_cidrs:\n    - 203.0.113.0/24\n"
	if err := os.WriteFile(configFile, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadConfigFromFiles(); err != nil {
		t.Fatalf("reload TFTP access policy: %v", err)
	}
	readResponse(false)
}
