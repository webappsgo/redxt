package startup

import (
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
)

func TestTFTPHealthCheckTracksConfiguredListener(t *testing.T) {
	health.Unregister(tftpHealthCheckKey)
	t.Cleanup(func() { health.Unregister(tftpHealthCheckKey) })

	cfg := &config.Config{}
	server := &Server{Config: cfg}
	server.registerTFTPHealthCheck()
	if _, exists := tftpHealthCheckValue(); exists {
		t.Fatal("TFTP health check was registered while TFTP was disabled")
	}

	cfg.TFTP.Enabled = true
	server.registerTFTPHealthCheck()
	health.RefreshRegistered()
	check, exists := tftpHealthCheckValue()
	if !exists || check.Value != health.CheckError || check.Critical {
		t.Fatalf("unavailable TFTP check = %+v, exists %t; want noncritical error", check, exists)
	}

	server.tftpHealthReady.Store(true)
	health.RefreshRegistered()
	check, exists = tftpHealthCheckValue()
	if !exists || check.Value != health.CheckOK {
		t.Fatalf("ready TFTP check = %+v, exists %t; want ok", check, exists)
	}

	if err := server.stopTFTP(); err != nil {
		t.Fatalf("stop TFTP: %v", err)
	}
	health.RefreshRegistered()
	check, exists = tftpHealthCheckValue()
	if !exists || check.Value != health.CheckError {
		t.Fatalf("stopped TFTP check = %+v, exists %t; want error", check, exists)
	}

	cfg.TFTP.Enabled = false
	server.registerTFTPHealthCheck()
	if _, exists := tftpHealthCheckValue(); exists {
		t.Fatal("TFTP health check remained registered after TFTP was disabled")
	}
}

func tftpHealthCheckValue() (health.RegisteredCheck, bool) {
	for _, check := range health.RegisteredChecks() {
		if check.Key == tftpHealthCheckKey {
			return check, true
		}
	}
	return health.RegisteredCheck{}, false
}
