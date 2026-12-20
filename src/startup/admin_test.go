package startup

import (
	"testing"

	"github.com/webappsgo/redxt/src/health"
)

func TestAdminServerStatusReportsRestartRequired(t *testing.T) {
	status := adminServerStatus(health.StatusRestartRequired)
	if status.Healthy || !status.Degraded || status.StatusText != "Restart Required" {
		t.Fatalf("admin status = %+v, want visible restart-required warning", status)
	}
}
