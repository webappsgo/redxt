package startup

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/handler"
)

func TestSecurityReportNotificationUsesConfiguredSecurityContact(t *testing.T) {
	report := handler.SecurityReportInput{
		SecurityRecipient: " security@example.test ",
		TrackingID:        "sec_0123456789abcdef",
		Severity:          "high",
		Component:         "login",
		Body:              "private report body",
	}
	notice, ok := securityReportNotificationFor(report, "-----BEGIN PGP MESSAGE-----\nopaque\n-----END PGP MESSAGE-----", "pgp", "admin@example.test")
	if !ok {
		t.Fatal("configured security contact did not produce a notification")
	}
	if notice.Recipient != "security@example.test" {
		t.Fatalf("recipient = %q, want the single configured security contact", notice.Recipient)
	}
	if !strings.Contains(notice.Body, "BEGIN PGP MESSAGE") || strings.Contains(notice.Body, report.Body) {
		t.Fatalf("notification body = %q, want only the project-key encrypted report", notice.Body)
	}
}

func TestSecurityReportNotificationFallsBackToAdminSummaryOnly(t *testing.T) {
	report := handler.SecurityReportInput{
		TrackingID: "sec_0123456789abcdef",
		Severity:   "high",
		Component:  "login",
		Body:       "private report body",
	}
	notice, ok := securityReportNotificationFor(report, "secret-ciphertext", "pgp", " admin@example.test ")
	if !ok {
		t.Fatal("configured admin contact did not receive the empty-security-address fallback")
	}
	if notice.Recipient != "admin@example.test" {
		t.Fatalf("recipient = %q, want the configured admin contact", notice.Recipient)
	}
	for _, want := range []string{report.TrackingID, report.Severity, report.Component, "--maintenance security export"} {
		if !strings.Contains(notice.Body, want) {
			t.Errorf("summary body %q does not contain %q", notice.Body, want)
		}
	}
	if strings.Contains(notice.Body, report.Body) || strings.Contains(notice.Body, "secret-ciphertext") {
		t.Fatalf("admin fallback contains report content: %q", notice.Body)
	}
}

func TestSecurityReportNotificationUsesAESFallbackCiphertext(t *testing.T) {
	report := handler.SecurityReportInput{SecurityRecipient: "security@example.test"}
	notice, ok := securityReportNotificationFor(report, "v1:encrypted-payload", "aes-256-gcm", "admin@example.test")
	if !ok || notice.Recipient != "security@example.test" {
		t.Fatalf("notification = %+v, ok = %v", notice, ok)
	}
	if !strings.Contains(notice.Body, "AES-256-GCM") || !strings.Contains(notice.Body, "v1:encrypted-payload") || strings.Contains(notice.Body, "admin@example.test") {
		t.Fatalf("AES fallback message = %q", notice.Body)
	}
}

func TestSecurityReportNotificationSkipsWhenNoContactIsConfigured(t *testing.T) {
	if notice, ok := securityReportNotificationFor(handler.SecurityReportInput{}, "ciphertext", "pgp", ""); ok {
		t.Fatalf("unexpected notification without a configured contact: %+v", notice)
	}
}
