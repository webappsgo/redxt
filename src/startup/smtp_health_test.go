package startup

import (
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
)

func TestConfiguredSMTPHealthCheckIsCachedAndPublicSafe(t *testing.T) {
	health.Unregister(smtpHealthCheckKey)
	t.Cleanup(func() { health.Unregister(smtpHealthCheckKey) })
	cfg := &config.Config{}
	cfg.Server.Notifications.Email.SMTP.Host = "smtp.example.test"
	cfg.Server.Notifications.Email.SMTP.Port = 587
	cfg.SetSMTPRuntime("smtp.example.test", 587, true)
	probeErr := error(nil)
	var gotHost string
	var gotPort int
	var gotTimeout time.Duration
	registerSMTPHealth(cfg, func(host string, port int, timeout time.Duration) error {
		gotHost, gotPort, gotTimeout = host, port, timeout
		return probeErr
	}, nil)
	health.RefreshRegistered()
	check := smtpHealthCheckValue(t)
	if check.Value != health.CheckOK || check.Critical {
		t.Fatalf("SMTP check = %+v, want noncritical ok", check)
	}
	if gotHost != "smtp.example.test" || gotPort != 587 || gotTimeout != 2*time.Second {
		t.Fatalf("SMTP probe args = (%q, %d, %s)", gotHost, gotPort, gotTimeout)
	}
	probeErr = errors.New("smtp unavailable")
	health.RefreshRegistered()
	if got := smtpHealthCheckValue(t).Value; got != health.CheckError {
		t.Fatalf("unavailable SMTP status = %q, want error", got)
	}
}

func TestSMTPHealthCheckIsOmittedWithoutConfiguredHost(t *testing.T) {
	health.Unregister(smtpHealthCheckKey)
	cfg := &config.Config{}
	cfg.SetSMTPRuntime("", 0, false)
	registerSMTPHealth(cfg, nil, nil)
	for _, check := range health.RegisteredChecks() {
		if check.Key == smtpHealthCheckKey {
			t.Fatal("SMTP health check was registered without a configured host")
		}
	}
}

func smtpHealthCheckValue(t *testing.T) health.RegisteredCheck {
	t.Helper()
	for _, check := range health.RegisteredChecks() {
		if check.Key == smtpHealthCheckKey {
			return check
		}
	}
	t.Fatal("SMTP delivery health check is not registered")
	return health.RegisteredCheck{}
}
