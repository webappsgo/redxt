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

func TestConfigureSMTPFirstRunAutodetectsAndPersists(t *testing.T) {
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
	if got := cfg.Server.Notifications.Email.SMTP; got.Host != "smtp.example.test" || got.Port != 587 {
		t.Fatalf("detected SMTP config = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(root, "server.yml")); err != nil {
		t.Fatalf("detected settings were not persisted: %v", err)
	}
}

func TestConfigureSMTPDoesNotAutodetectAfterFirstRun(t *testing.T) {
	cfg := &config.Config{}
	called := false
	configureSMTP(context.Background(), cfg, false, "", nil,
		func(string, time.Duration) (notify.AutodetectResult, bool) {
			called = true
			return notify.AutodetectResult{Host: "smtp.example.test", Port: 25}, true
		}, nil)
	if called {
		t.Fatal("autodetection ran after first run")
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
}
