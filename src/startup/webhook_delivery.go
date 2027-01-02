package startup

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/notify"
)

type queuedWebhookEvent struct {
	Role      string `json:"role"`
	Event     string `json:"event"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	Severity  string `json:"severity"`
	Timestamp string `json:"timestamp"`
	AppURL    string `json:"app_url"`
	Tracking  string `json:"tracking_id,omitempty"`
	Project   string `json:"project_name"`
	Version   string `json:"project_version"`
}

func (s *Server) queueWebhookEvent(ctx context.Context, event notify.WebhookEvent) error {
	if s == nil || s.ServerDB == nil {
		return fmt.Errorf("startup: webhook queue database is unavailable")
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	event.Timestamp = event.Timestamp.UTC().Truncate(time.Second)
	event.AppURL = s.Config.Server.PublicOrigin
	event.Project = "redxt"
	event.Version = version.Version()
	payload, err := json.Marshal(queuedWebhookEvent{
		Role: event.Role, Event: event.Event, Subject: event.Subject, Body: event.Body,
		Severity: event.Severity, Timestamp: event.Timestamp.Format(time.RFC3339),
		AppURL: event.AppURL, Tracking: event.Tracking, Project: event.Project, Version: event.Version,
	})
	if err != nil {
		return fmt.Errorf("startup: encode webhook summary: %w", err)
	}
	for _, transport := range webhookTransports {
		if _, _, ok := effectiveWebhook(&s.Config.Server.Contact, event.Role, transport); !ok {
			continue
		}
		id, err := notify.NewWebhookID()
		if err != nil {
			return err
		}
		if err := database.EnqueueOutboundWebhook(ctx, s.ServerDB, database.OutboundWebhookDelivery{
			ID: id, Role: event.Role, Transport: transport, Payload: payload,
			NextAttemptAt: time.Now().Unix(), CreatedAt: time.Now().Unix(),
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) queueHTTPPolicyHit() {
	_ = s.queueWebhookEvent(context.Background(), notify.WebhookEvent{
		Role: "security", Event: "policy_hit", Subject: "HTTP request blocked by policy",
		Body: "A blocked HTTP request matched a configured server policy.", Severity: "warning",
	})
}

var webhookTransports = []string{"telegram", "discord", "slack", "generic"}

func effectiveWebhook(contact *config.Contact, role, transport string) (string, string, bool) {
	if contact == nil {
		return "", "", false
	}
	roles := map[string]*config.ContactRole{
		"admin": &contact.Admin, "security": &contact.Security,
		"abuse": &contact.Abuse, "general": &contact.General,
	}
	chain := []string{role}
	switch role {
	case "security":
		chain = append(chain, "admin")
	case "abuse":
		chain = append(chain, "general", "admin")
	case "general":
		chain = append(chain, "admin")
	}
	for _, name := range chain {
		configured := roles[name]
		if configured == nil {
			continue
		}
		endpoint := configured.Webhooks[transport]
		secret := configured.WebhookSecrets[transport]
		if endpoint != "" && secret != "" {
			return endpoint, secret, true
		}
	}
	return "", "", false
}

func (s *Server) hasWebhookForRole(role string) bool {
	for _, transport := range webhookTransports {
		if _, _, ok := effectiveWebhook(&s.Config.Server.Contact, role, transport); ok {
			return true
		}
	}
	return false
}

func (s *Server) deliverQueuedWebhooks(ctx context.Context) error {
	if s == nil || s.ServerDB == nil {
		return nil
	}
	for i := 0; i < 100; i++ {
		now := time.Now().UTC()
		delivery, ok, err := database.ClaimOutboundWebhook(ctx, s.ServerDB, now.Unix(), now.Add(time.Minute).Unix())
		if err != nil || !ok {
			return err
		}
		var event queuedWebhookEvent
		if err := json.Unmarshal(delivery.Payload, &event); err != nil {
			if completeErr := database.CompleteOutboundWebhook(ctx, s.ServerDB, delivery.ID); completeErr != nil {
				return completeErr
			}
			s.logWebhookFailure(delivery.Role, delivery.Transport, "queued summary is invalid")
			continue
		}
		endpoint, secret, configured := effectiveWebhook(&s.Config.Server.Contact, delivery.Role, delivery.Transport)
		if !configured {
			if err := database.CompleteOutboundWebhook(ctx, s.ServerDB, delivery.ID); err != nil {
				return err
			}
			continue
		}
		timestamp, err := time.Parse(time.RFC3339, event.Timestamp)
		if err != nil {
			if err := database.CompleteOutboundWebhook(ctx, s.ServerDB, delivery.ID); err != nil {
				return err
			}
			s.logWebhookFailure(delivery.Role, delivery.Transport, "queued timestamp is invalid")
			continue
		}
		if err := database.MarkOutboundWebhookAttempt(ctx, s.ServerDB, delivery.ID, now.Unix()); err != nil {
			return err
		}
		result, sendErr := notify.DeliverWebhook(ctx, notify.WebhookDelivery{
			Transport: delivery.Transport, URL: endpoint, Secret: secret, ID: delivery.ID,
			AppName: s.Config.Server.ApplicationName,
			Event: notify.WebhookEvent{Role: event.Role, Event: event.Event, Subject: event.Subject,
				Body: event.Body, Severity: event.Severity, Timestamp: timestamp, AppURL: event.AppURL,
				Tracking: event.Tracking, Project: event.Project, Version: event.Version},
		})
		if sendErr == nil && result.Delivered {
			if err := database.CompleteOutboundWebhook(ctx, s.ServerDB, delivery.ID); err != nil {
				return err
			}
			continue
		}
		if sendErr == nil && result.Permanent {
			if err := database.CompleteOutboundWebhook(ctx, s.ServerDB, delivery.ID); err != nil {
				return err
			}
			s.logWebhookFailure(delivery.Role, delivery.Transport, fmt.Sprintf("permanent HTTP status %d", result.StatusCode))
			continue
		}
		delay, retry := notify.WebhookRetryDelay(delivery.AttemptCount, result.RetryAfter)
		if !retry {
			if err := database.CompleteOutboundWebhook(ctx, s.ServerDB, delivery.ID); err != nil {
				return err
			}
			s.logWebhookFailure(delivery.Role, delivery.Transport, "retry schedule exhausted")
			continue
		}
		status := result.StatusCode
		if sendErr != nil {
			status = 0
		}
		if err := database.RetryOutboundWebhook(ctx, s.ServerDB, delivery.ID, delivery.AttemptCount+1, now.Unix(), status, now.Add(delay).Unix()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) logWebhookFailure(role, transport, reason string) {
	if s == nil || s.Log == nil {
		return
	}
	key := role + "." + transport
	now := time.Now()
	s.webhookFailureMu.Lock()
	if s.webhookFailureLast == nil {
		s.webhookFailureLast = make(map[string]time.Time)
	}
	last := s.webhookFailureLast[key]
	if now.Sub(last) < time.Minute {
		s.webhookFailureMu.Unlock()
		return
	}
	s.webhookFailureLast[key] = now
	s.webhookFailureMu.Unlock()
	s.Log.Errorf("notify.webhook_failed role=%s transport=%s reason=%s", role, transport, reason)
}
