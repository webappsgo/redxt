package startup

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/notify"
)

func TestEffectiveWebhookUsesPerTransportRoleFallback(t *testing.T) {
	contact := &config.Contact{
		Security: config.ContactRole{
			Webhooks:       map[string]string{"generic": "https://security.example/hook"},
			WebhookSecrets: map[string]string{"generic": "security-key"},
		},
		Admin: config.ContactRole{
			Webhooks:       map[string]string{"slack": "https://admin.example/hook"},
			WebhookSecrets: map[string]string{"slack": "admin-key"},
		},
	}
	if endpoint, secret, ok := effectiveWebhook(contact, "security", "generic"); !ok || endpoint != "https://security.example/hook" || secret != "security-key" {
		t.Fatalf("security generic webhook = (%q, %q, %t)", endpoint, secret, ok)
	}
	if endpoint, secret, ok := effectiveWebhook(contact, "security", "slack"); !ok || endpoint != "https://admin.example/hook" || secret != "admin-key" {
		t.Fatalf("security Slack fallback = (%q, %q, %t)", endpoint, secret, ok)
	}
}

func TestQueueWebhookEventStoresSummaryWithoutEndpointCredentials(t *testing.T) {
	db, err := database.Open(config.Database{Type: database.DriverSQLite}, t.TempDir(), database.ServerDBFile, "server")
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("create server schema: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://hooks.example/credential"}
	cfg.Server.Contact.Admin.WebhookSecrets = map[string]string{"generic": "signing-secret"}
	s := &Server{Config: cfg, ServerDB: db}
	err = s.queueWebhookEvent(context.Background(), notify.WebhookEvent{
		Role: "admin", Event: "security_alert", Subject: "Alert", Body: "Review the admin panel.",
		Severity: "warning", Timestamp: time.Date(2026, 12, 23, 2, 4, 5, 0, time.FixedZone("offset", -5*60*60)),
	})
	if err != nil {
		t.Fatalf("queue webhook event: %v", err)
	}
	rows, cancel, err := database.QueryContext(context.Background(), db, database.TimeoutSimple,
		`SELECT id, role, transport, payload FROM outbound_webhook_deliveries`)
	if err != nil {
		t.Fatalf("read queued webhook: %v", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		t.Fatal("queued webhook was not persisted")
	}
	var id, role, transport string
	var payload string
	if err := rows.Scan(&id, &role, &transport, &payload); err != nil {
		t.Fatalf("scan queued webhook: %v", err)
	}
	parsedID, parseErr := uuid.Parse(id)
	if parseErr != nil || parsedID.Version() != 7 || role != "admin" || transport != "generic" {
		t.Fatalf("queued delivery metadata = (%q, %q, %q)", id, role, transport)
	}
	var event queuedWebhookEvent
	if err := json.Unmarshal([]byte(payload), &event); err != nil {
		t.Fatalf("decode queued payload: %v", err)
	}
	if event.Event != "security_alert" || event.Timestamp != "2026-12-23T07:04:05Z" || event.Body != "Review the admin panel." {
		t.Fatalf("queued event = %#v", event)
	}
	if strings.Contains(payload, "credential") || strings.Contains(payload, "signing-secret") {
		t.Fatalf("queued payload contains endpoint credentials: %s", payload)
	}
}
