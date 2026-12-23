package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDeliverWebhookSignsStableBodyAndReportsRetry(t *testing.T) {
	const secret = "webhook-test-secret"
	const id = "0194f4e0-7c00-7abc-8def-0123456789ab"
	var gotBody []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(gotBody)
		if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); r.Header.Get("X-Webhook-Signature") != want {
			t.Errorf("signature = %q, want HMAC of raw request body", r.Header.Get("X-Webhook-Signature"))
		}
		if got := r.Header.Get("X-Webhook-ID"); got != id {
			t.Errorf("webhook id = %q, want %q", got, id)
		}
		if _, err := strconv.ParseInt(r.Header.Get("X-Webhook-Timestamp"), 10, 64); err != nil {
			t.Errorf("timestamp is not Unix seconds: %v", err)
		}
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	eventAt := time.Date(2026, 1, 15, 10, 30, 0, 987654321, time.FixedZone("test", 3600))
	result, err := deliverWebhook(context.Background(), WebhookDelivery{
		Transport: "generic", URL: server.URL, Secret: secret, ID: id,
		Event: WebhookEvent{Role: "admin", Event: "backup_failed", Subject: "Backup failed", Body: "Review status.", Severity: "critical", Timestamp: eventAt},
	}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if result.StatusCode != http.StatusTooManyRequests || result.Delivered || result.Permanent || result.RetryAfter != 2*time.Minute {
		t.Fatalf("unexpected response classification: %#v", result)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["timestamp"] != "2026-01-15T09:30:00Z" {
		t.Fatalf("event timestamp = %#v", payload["timestamp"])
	}
}

func TestDeliverWebhookRejectsInvalidConfigAndDoesNotFollowRedirect(t *testing.T) {
	credentialURL := (&url.URL{Scheme: "https", User: url.UserPassword("user", "pass"), Host: "example.test", Path: "/hook"}).String()
	for _, raw := range []string{"http://example.test/hook", credentialURL, "https://example.test/hook#fragment"} {
		if _, err := DeliverWebhook(context.Background(), WebhookDelivery{Transport: "generic", URL: raw, Secret: "s", ID: "0194f4e0-7c00-7abc-8def-0123456789ab", Event: WebhookEvent{Role: "admin", Event: "test"}}); err == nil {
			t.Errorf("DeliverWebhook accepted %q", raw)
		}
	}

	redirected := false
	destination := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer destination.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer origin.Close()
	if _, err := deliverWebhook(context.Background(), WebhookDelivery{Transport: "generic", URL: origin.URL, Secret: "s", ID: "0194f4e0-7c00-7abc-8def-0123456789ab", Event: WebhookEvent{Role: "admin", Event: "test", Timestamp: time.Now()}}, origin.Client()); err != nil {
		t.Fatal(err)
	}
	if redirected {
		t.Fatal("webhook client followed redirect")
	}
}

func TestDeliverWebhookRejectsPrivateDestination(t *testing.T) {
	called := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer server.Close()
	_, err := DeliverWebhook(context.Background(), WebhookDelivery{
		Transport: "generic", URL: server.URL, Secret: "s", ID: "0194f4e0-7c00-7abc-8def-0123456789ab",
		Event: WebhookEvent{Role: "admin", Event: "test", Timestamp: time.Now()},
	})
	if err == nil {
		t.Fatal("DeliverWebhook reached a private destination")
	}
	if called {
		t.Fatal("webhook request reached a private destination")
	}
}

func TestTelegramWebhookAddsEncodedText(t *testing.T) {
	target, _ := url.Parse("https://api.telegram.org/bot123/sendMessage?chat_id=456&parse_mode=HTML")
	body, rawURL, contentType, err := webhookBody("telegram", target, WebhookEvent{Subject: "hello & goodbye"}, "redxt")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(rawURL)
	if parsed.Query().Get("text") != "hello & goodbye" || parsed.Query().Get("parse_mode") != "HTML" || contentType != "" || len(body) != 0 {
		t.Fatalf("unexpected Telegram request: url=%q content-type=%q body=%q", rawURL, contentType, body)
	}
}

func TestWebhookRetryDelayUsesSixStepsAndLongerRetryAfter(t *testing.T) {
	want := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
	for index, expected := range want {
		got, ok := WebhookRetryDelay(index, 0)
		if !ok || got != expected {
			t.Errorf("retry %d = (%s, %v), want (%s, true)", index, got, ok, expected)
		}
	}
	if got, ok := WebhookRetryDelay(0, 2*time.Minute); !ok || got != 2*time.Minute {
		t.Errorf("long Retry-After = (%s, %v), want (2m, true)", got, ok)
	}
	if got, ok := WebhookRetryDelay(5, time.Hour); !ok || got != 24*time.Hour {
		t.Errorf("short Retry-After = (%s, %v), want (24h, true)", got, ok)
	}
	if got, ok := WebhookRetryDelay(6, 48*time.Hour); ok || got != 0 {
		t.Errorf("retry after schedule = (%s, %v), want (0, false)", got, ok)
	}
}

func TestParseWebhookRetryAfterHandlesOverflow(t *testing.T) {
	got := parseWebhookRetryAfter("9223372036854775807", time.Now())
	if got != time.Duration(1<<63-1) {
		t.Fatalf("overflowing Retry-After = %s, want maximum duration", got)
	}
}

func TestNewWebhookIDIsUUIDv7(t *testing.T) {
	id, err := NewWebhookID()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := uuid.Parse(id)
	if err != nil || parsed.Version() != 7 {
		t.Fatalf("generated webhook id %q is not UUID v7: %v", id, err)
	}
}

func TestWebhookRequestFailureDoesNotExposeURLCredentials(t *testing.T) {
	_, err := DeliverWebhook(context.Background(), WebhookDelivery{
		Transport: "generic", URL: "https://127.0.0.1:1/hook?token=private-value", Secret: "signing-key",
		ID:    "0194f4e0-7c00-7abc-8def-0123456789ab",
		Event: WebhookEvent{Role: "admin", Event: "test", Timestamp: time.Now()},
	})
	if err == nil || strings.Contains(err.Error(), "private-value") || strings.Contains(err.Error(), "signing-key") {
		t.Fatalf("request failure leaked sensitive data: %v", err)
	}
}
