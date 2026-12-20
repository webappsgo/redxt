package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestDomainSSLStorageRoundTripsEncryptedMaterial(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "ssl-owner", "ssl-owner@example.test")
	org := makeOrg(t, s, "ssl-owner-org", owner.ID)
	domain, err := s.CreateDomain(ctx, model.Domain{
		OrgID: org.ID, Name: "ssl.example.test", VerificationToken: "verify-token",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	domain.SSLEnabled = true
	domain.SSLStatus = model.SSLIssued
	domain.SSLChallenge = "dns-01"
	domain.SSLProvider = "cloudflare"
	domain.SSLCredentials = "v1:encrypted-provider-credentials"
	domain.SSLCertPEM = "v1:encrypted-certificate"
	domain.SSLKeyPEM = "v1:encrypted-private-key"
	domain.SSLIssuedAt = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	domain.SSLExpiresAt = domain.SSLIssuedAt.Add(90 * 24 * time.Hour)
	if err := s.SetDomainSSL(ctx, domain); err != nil {
		t.Fatalf("SetDomainSSL: %v", err)
	}
	got, err := s.DomainByID(ctx, domain.ID)
	if err != nil {
		t.Fatalf("DomainByID: %v", err)
	}
	if got.SSLProvider != domain.SSLProvider || got.SSLCredentials != domain.SSLCredentials ||
		got.SSLCertPEM != domain.SSLCertPEM || got.SSLKeyPEM != domain.SSLKeyPEM ||
		!got.SSLIssuedAt.Equal(domain.SSLIssuedAt) || !got.SSLExpiresAt.Equal(domain.SSLExpiresAt) {
		t.Fatalf("SSL state round trip = %+v", got)
	}
}

func TestDomainAuditSnapshotSurvivesDomainDeletion(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "audit-domain-owner", "audit-domain-owner@example.test")
	org := makeOrg(t, s, "audit-domain-org", owner.ID)
	domain, err := s.CreateDomain(ctx, model.Domain{
		OrgID: org.ID, Name: "history.example.test", VerificationToken: "verify-token",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if err := s.RecordDomainAudit(ctx, model.AuditEntry{
		SubjectID: domain.ID, Event: EventDomainAdded, ActorType: model.ActorUser, ActorID: owner.ID,
	}); err != nil {
		t.Fatalf("RecordDomainAudit: %v", err)
	}
	if err := s.DeleteDomain(ctx, domain.ID); err != nil {
		t.Fatalf("DeleteDomain: %v", err)
	}
	var savedID sql.NullInt64
	var name, action string
	err = s.db.QueryRowContext(ctx,
		`SELECT domain_id, domain_name, action FROM custom_domain_audit_history WHERE domain_name = ?`, domain.Name,
	).Scan(&savedID, &name, &action)
	if err != nil {
		t.Fatalf("read audit snapshot: %v", err)
	}
	if savedID.Valid || name != domain.Name || action != EventDomainAdded {
		t.Fatalf("snapshot = (%v, %q, %q), want null domain ID and preserved name/action", savedID, name, action)
	}
}
