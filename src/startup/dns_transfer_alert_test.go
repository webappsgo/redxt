package startup

import (
	"context"
	"testing"
)

type dnsTransferAlertCapture struct {
	detection string
	details   map[string]any
}

func (c *dnsTransferAlertCapture) NotifySecurityAlert(_ context.Context, detection string, details map[string]any) {
	c.detection = detection
	c.details = details
}

func TestNotifyZoneTransferAlertReportsFailedAttempts(t *testing.T) {
	capture := &dnsTransferAlertCapture{}
	notifyZoneTransferAlert(capture, "192.0.2.8", "xfr.example.", "example.test.", "denied")
	if capture.detection != "dns.zone_transfer" {
		t.Fatalf("detection = %q, want dns.zone_transfer", capture.detection)
	}
	for key, want := range map[string]string{
		"source_ip": "192.0.2.8",
		"key_name":  "xfr.example.",
		"zone":      "example.test.",
		"outcome":   "denied",
	} {
		if got := capture.details[key]; got != want {
			t.Errorf("details[%q] = %v, want %q", key, got, want)
		}
	}
}

func TestNotifyZoneTransferAlertSkipsSuccessfulTransfers(t *testing.T) {
	capture := &dnsTransferAlertCapture{}
	notifyZoneTransferAlert(capture, "192.0.2.8", "xfr.example.", "example.test.", "completed")
	if capture.detection != "" || capture.details != nil {
		t.Fatalf("successful transfer generated alert: %+v", capture)
	}
}
