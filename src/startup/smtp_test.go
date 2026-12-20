package startup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/notify"
)

func TestConfigureSMTPAutodetectsInMemoryWithoutPersisting(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.SetPath(filepath.Join(root, "server.yml"))
	var gotFQDN string
	var gotTimeout time.Duration
	configureSMTP(context.Background(), cfg, true, "mail.example.test", nil,
		func(fqdn string, timeout time.Duration) (notify.AutodetectResult, bool) {
			gotFQDN, gotTimeout = fqdn, timeout
			return notify.AutodetectResult{Host: "smtp.example.test", Port: 587, Source: "test"}, true
		}, nil)

	if gotFQDN != "mail.example.test" || gotTimeout != 500*time.Millisecond {
		t.Fatalf("autodetect args = (%q, %s), want (%q, 500ms)", gotFQDN, gotTimeout, "mail.example.test")
	}
	if got := cfg.Server.Notifications.Email.SMTP; got.Host != "" {
		t.Fatalf("detected SMTP endpoint was written to config: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(root, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("autodetected endpoint unexpectedly persisted: stat err=%v", err)
	}
	if host, port, available := cfg.SMTPRuntime(); host != "smtp.example.test" || port != 587 || !available {
		t.Fatalf("runtime SMTP = (%q, %d, %v)", host, port, available)
	}
}

func TestConfigureSMTPAutodetectsOnRestartWhenHostIsUnset(t *testing.T) {
	cfg := &config.Config{}
	called := false
	configureSMTP(context.Background(), cfg, false, "", nil,
		func(string, time.Duration) (notify.AutodetectResult, bool) {
			called = true
			return notify.AutodetectResult{Host: "smtp.example.test", Port: 25}, true
		}, nil)
	if !called {
		t.Fatal("autodetection did not run after restart")
	}
}

func TestConfigureSMTPTestsConfiguredHost(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Notifications.Email.SMTP.Host = "smtp.example.test"
	cfg.Server.Notifications.Email.SMTP.Port = 2525
	var gotHost string
	var gotPort int
	var gotTimeout time.Duration
	configureSMTP(context.Background(), cfg, true, "", nil,
		func(string, time.Duration) (notify.AutodetectResult, bool) {
			t.Fatal("autodetection ran with a configured SMTP host")
			return notify.AutodetectResult{}, false
		}, func(host string, port int, timeout time.Duration) error {
			gotHost, gotPort, gotTimeout = host, port, timeout
			return nil
		})
	if gotHost != "smtp.example.test" || gotPort != 2525 || gotTimeout != 2*time.Second {
		t.Fatalf("connection test args = (%q, %d, %s)", gotHost, gotPort, gotTimeout)
	}
	if host, port, available := cfg.SMTPRuntime(); host != gotHost || port != gotPort || !available {
		t.Fatalf("runtime SMTP = (%q, %d, %v)", host, port, available)
	}
}
