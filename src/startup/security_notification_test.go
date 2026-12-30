package startup

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/i18n"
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
	notice, ok := securityReportNotificationFor(report, "-----BEGIN PGP MESSAGE-----\nopaque\n-----END PGP MESSAGE-----", "pgp", "admin@example.test", "en")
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
	notice, ok := securityReportNotificationFor(report, "secret-ciphertext", "pgp", " admin@example.test ", "en")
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
	notice, ok := securityReportNotificationFor(report, "v1:encrypted-payload", "aes-256-gcm", "admin@example.test", "en")
	if !ok || notice.Recipient != "security@example.test" {
		t.Fatalf("notification = %+v, ok = %v", notice, ok)
	}
	if !strings.Contains(notice.Body, "AES-256-GCM") || !strings.Contains(notice.Body, "v1:encrypted-payload") || strings.Contains(notice.Body, "admin@example.test") {
		t.Fatalf("AES fallback message = %q", notice.Body)
	}
}

func TestSecurityReportNotificationSkipsWhenNoContactIsConfigured(t *testing.T) {
	if notice, ok := securityReportNotificationFor(handler.SecurityReportInput{}, "ciphertext", "pgp", "", "en"); ok {
		t.Fatalf("unexpected notification without a configured contact: %+v", notice)
	}
}

func TestSecurityReportNotificationUsesConfiguredLocale(t *testing.T) {
	report := handler.SecurityReportInput{
		SecurityRecipient: "security@example.test",
		Severity:          "high",
		Component:         "login",
		TrackingID:        "sec_0123456789abcdef",
	}
	notice, ok := securityReportNotificationFor(report, "ciphertext", "aes-256-gcm", "admin@example.test", "de")
	if !ok {
		t.Fatal("configured security contact did not produce a notification")
	}
	wantAES := i18n.TranslateFormat("de", "security.report_mail.aes_fallback", map[string]string{"encrypted_body": "ciphertext"})
	if notice.Subject != i18n.Translate("de", "security.report_mail.subject") || notice.Body != wantAES {
		t.Fatalf("notification subject/body did not use German translations: %+v", notice)
	}
	summary, ok := securityReportNotificationFor(handler.SecurityReportInput{Severity: "high", Component: "login", TrackingID: report.TrackingID}, "ciphertext", "pgp", "admin@example.test", "de")
	if !ok || !strings.Contains(summary.Body, i18n.TranslateFormat("de", "security.report_mail.admin_summary", map[string]string{
		"severity": report.Severity, "component": report.Component, "tracking_id": report.TrackingID,
	})) {
		t.Fatalf("admin summary did not use German translation: %+v, ok=%v", summary, ok)
	}
}

func TestSecurityReportEncryptedMessageUsesSameLocalizedExportBody(t *testing.T) {
	const encrypted = "v1:encrypted-payload"
	mailBody := securityReportEncryptedMessage(encrypted, "aes-256-gcm", "fr")
	exportBody := securityReportEncryptedMessage(encrypted, "aes-256-gcm", "fr")
	want := i18n.TranslateFormat("fr", "security.report_mail.aes_fallback", map[string]string{"encrypted_body": encrypted})
	if mailBody != exportBody || mailBody != want {
		t.Fatalf("mail/export message mismatch or untranslated fallback: mail=%q export=%q", mailBody, exportBody)
	}
}

func TestSecurityReportAcknowledgmentUsesRequestLanguage(t *testing.T) {
	const trackingID = "sec_0123456789abcdef"
	const statusURL = "https://example.test/server/security/report/" + trackingID + "?token=opaque"
	want := i18n.TranslateFormat("es", "security.report_mail.acknowledgment", map[string]string{
		"tracking_id": trackingID, "status_url": statusURL,
	})
	if got := securityReportAcknowledgment(trackingID, statusURL, "es"); got != want || !strings.Contains(got, statusURL) {
		t.Fatalf("acknowledgment = %q, want Spanish message with status URL %q", got, statusURL)
	}
}
