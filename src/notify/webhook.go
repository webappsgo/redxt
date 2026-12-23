package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/common/urlutil"
	"github.com/webappsgo/redxt/src/common/version"
)

// WebhookEvent is a summary-only notification. Sensitive report content must
// never be placed in Body or Subject.
type WebhookEvent struct {
	Role      string    `json:"role"`
	Event     string    `json:"event"`
	Subject   string    `json:"subject"`
	Body      string    `json:"body"`
	Severity  string    `json:"severity"`
	Timestamp time.Time `json:"-"`
	AppURL    string    `json:"app_url"`
	Tracking  string    `json:"tracking_id,omitempty"`
	Project   string    `json:"project_name"`
	Version   string    `json:"project_version"`
}

// WebhookDelivery identifies a configured endpoint and signing key.
type WebhookDelivery struct {
	Transport string
	URL       string
	Secret    string
	ID        string
	AppName   string
	Event     WebhookEvent
}

// NewWebhookID creates the UUID v7 that must be persisted with a queued event
// and reused unchanged for every retry.
func NewWebhookID() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("notify: generate webhook id: %w", err)
	}
	return id.String(), nil
}

// WebhookResult describes one attempt. RetryAfter is parsed from the response
// and can be compared with the caller's durable retry schedule.
type WebhookResult struct {
	StatusCode int
	RetryAfter time.Duration
	Delivered  bool
	Permanent  bool
}

// WebhookRequestError preserves retry classification without exposing endpoint
// URLs, which may contain provider credentials, in its rendered message.
type WebhookRequestError struct {
	err error
}

func (e *WebhookRequestError) Error() string { return "notify: webhook request failed" }

func (e *WebhookRequestError) Unwrap() error { return e.err }

var webhookRetrySchedule = [...]time.Duration{
	time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	time.Hour,
	6 * time.Hour,
	24 * time.Hour,
}

// WebhookRetryDelay returns the delay for a zero-based retry number. A longer
// valid Retry-After value replaces the configured delay; false means drop.
func WebhookRetryDelay(retryNumber int, retryAfter time.Duration) (time.Duration, bool) {
	if retryNumber < 0 || retryNumber >= len(webhookRetrySchedule) {
		return 0, false
	}
	delay := webhookRetrySchedule[retryNumber]
	if retryAfter > delay {
		delay = retryAfter
	}
	return delay, true
}

// DeliverWebhook sends one signed attempt. It deliberately does not retry;
// durable callers own the PART 12 six-step retry schedule and keep ID stable.
func DeliverWebhook(ctx context.Context, delivery WebhookDelivery) (WebhookResult, error) {
	return deliverWebhook(ctx, delivery, nil)
}

func deliverWebhook(ctx context.Context, delivery WebhookDelivery, testClient *http.Client) (WebhookResult, error) {
	transport := strings.ToLower(strings.TrimSpace(delivery.Transport))
	if transport != "telegram" && transport != "discord" && transport != "slack" && transport != "generic" {
		return WebhookResult{}, fmt.Errorf("notify: unsupported webhook transport %q", transport)
	}
	if delivery.Secret == "" || delivery.Event.Event == "" || delivery.Event.Role == "" || delivery.Event.Timestamp.IsZero() {
		return WebhookResult{}, errors.New("notify: webhook secret, role, event and event timestamp are required")
	}
	target, err := url.Parse(strings.TrimSpace(delivery.URL))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return WebhookResult{}, errors.New("notify: webhook URL must be an HTTPS URL without credentials or fragment")
	}
	if transport == "telegram" && target.Query().Get("chat_id") == "" {
		return WebhookResult{}, errors.New("notify: Telegram webhook URL requires chat_id")
	}
	if uuid.Validate(delivery.ID) != nil || uuid.MustParse(delivery.ID).Version() != 7 {
		return WebhookResult{}, errors.New("notify: webhook id must be a UUID v7")
	}
	delivery.Event.Timestamp = delivery.Event.Timestamp.UTC().Truncate(time.Second)
	body, requestURL, contentType, err := webhookBody(transport, target, delivery.Event, delivery.AppName)
	if err != nil {
		return WebhookResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewReader(body))
	if err != nil {
		return WebhookResult{}, err
	}
	signature := hmac.New(sha256.New, []byte(delivery.Secret))
	_, _ = signature.Write(body)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(signature.Sum(nil)))
	req.Header.Set("X-Webhook-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("X-Webhook-ID", delivery.ID)
	req.Header.Set("X-Webhook-Event", delivery.Event.Event)
	client := urlutil.NewPublicHTTPSClient(30 * time.Second)
	if testClient != nil {
		*client = *testClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return WebhookResult{}, &WebhookRequestError{err: err}
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	result := WebhookResult{StatusCode: response.StatusCode}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		result.Delivered = true
		return result, nil
	}
	result.Permanent = response.StatusCode < 500 && response.StatusCode != http.StatusRequestTimeout && response.StatusCode != http.StatusTooManyRequests
	result.RetryAfter = parseWebhookRetryAfter(response.Header.Get("Retry-After"), time.Now())
	return result, nil
}

func webhookBody(transport string, target *url.URL, event WebhookEvent, appName string) ([]byte, string, string, error) {
	message := strings.TrimSpace(event.Subject)
	if appName == "" {
		appName = "redxt"
	}
	if event.Body != "" {
		if message != "" {
			message += "\n"
		}
		message += event.Body
	}
	switch transport {
	case "telegram":
		query := target.Query()
		query.Set("text", message)
		target.RawQuery = query.Encode()
		return nil, target.String(), "", nil
	case "discord":
		data, err := json.Marshal(struct {
			Content  string `json:"content"`
			Username string `json:"username"`
		}{message, appName})
		return data, target.String(), "application/json", err
	case "slack":
		data, err := json.Marshal(struct {
			Text string `json:"text"`
		}{message})
		return data, target.String(), "application/json", err
	default:
		data := struct {
			Role           string `json:"role"`
			Event          string `json:"event"`
			Subject        string `json:"subject"`
			Body           string `json:"body"`
			Severity       string `json:"severity"`
			Timestamp      string `json:"timestamp"`
			ProjectName    string `json:"project_name"`
			ProjectVersion string `json:"project_version"`
			AppURL         string `json:"app_url"`
			TrackingID     string `json:"tracking_id,omitempty"`
		}{event.Role, event.Event, event.Subject, event.Body, event.Severity, event.Timestamp.Format("2006-01-02T15:04:05Z"), "redxt", version.Version(), event.AppURL, event.Tracking}
		payload, err := json.Marshal(data)
		return payload, target.String(), "application/json", err
	}
}

func parseWebhookRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		maxSeconds := int64((time.Duration(1<<63 - 1)) / time.Second)
		if seconds > maxSeconds {
			return time.Duration(1<<63 - 1)
		}
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}
