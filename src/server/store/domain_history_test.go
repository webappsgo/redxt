package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestLegacyDomainAuditRowsAreCopiedWithNameSnapshot(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "legacy-domain-owner", "legacy-domain-owner@example.test")
	org := makeOrg(t, s, "legacy-domain-org", owner.ID)
	domain, err := s.CreateDomain(ctx, model.Domain{
		OrgID: org.ID, Name: "legacy.example.test", VerificationToken: "verify-token",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO custom_domain_audit (domain_id, event, actor_type, actor_id, details)
		 VALUES (?, ?, ?, ?, '{}')`, domain.ID, EventDomainAdded, model.ActorUser, owner.ID); err != nil {
		t.Fatalf("insert legacy audit row: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, s.db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	var savedID sql.NullInt64
	var name, action string
	if err := s.db.QueryRowContext(ctx,
		`SELECT domain_id, domain_name, action FROM custom_domain_audit_history WHERE legacy_id = 1`,
	).Scan(&savedID, &name, &action); err != nil {
		t.Fatalf("read migrated audit row: %v", err)
	}
	if !savedID.Valid || savedID.Int64 != domain.ID || name != domain.Name || action != EventDomainAdded {
		t.Fatalf("migrated audit = (%v, %q, %q)", savedID, name, action)
	}
}

func TestListExpiredUnverifiedDomainsFiltersByStatusAndExpiry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "cleanup-domain-owner", "cleanup-domain-owner@example.test")
	org := makeOrg(t, s, "cleanup-domain-org", owner.ID)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, domain := range []model.Domain{
		{Name: "expired.example.test", VerificationToken: "expired", VerificationExpiresAt: now.Add(-time.Hour)},
		{Name: "future.example.test", VerificationToken: "future", VerificationExpiresAt: now.Add(time.Hour)},
		{Name: "no-expiry.example.test", VerificationToken: "none"},
	} {
		if _, err := s.CreateDomain(ctx, model.Domain{OrgID: org.ID, Name: domain.Name,
			VerificationToken: domain.VerificationToken, VerificationExpiresAt: domain.VerificationExpiresAt}); err != nil {
			t.Fatalf("CreateDomain(%q): %v", domain.Name, err)
		}
	}
	domains, err := s.ListExpiredUnverifiedDomains(ctx, now, 10)
	if err != nil {
		t.Fatalf("ListExpiredUnverifiedDomains: %v", err)
	}
	if len(domains) != 1 || domains[0].Name != "expired.example.test" {
		t.Fatalf("expired domains = %+v, want only expired.example.test", domains)
	}
}

func TestListDomainsByOwnerPageReturnsBoundedRowsAndTotal(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "page-domain-owner", "page-domain-owner@example.test")
	org := makeOrg(t, s, "page-domain-org", owner.ID)
	for _, name := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		if _, err := s.CreateDomain(ctx, model.Domain{OrgID: org.ID, OwnerType: "org", OwnerID: org.ID,
			Name: name, VerificationToken: "verify-" + name}); err != nil {
			t.Fatalf("CreateDomain(%q): %v", name, err)
		}
	}
	page, total, err := s.ListDomainsByOwnerPage(ctx, "org", org.ID, 2, 1)
	if err != nil {
		t.Fatalf("ListDomainsByOwnerPage: %v", err)
	}
	if total != 3 || len(page) != 2 || page[0].Name != "b.example.test" || page[1].Name != "c.example.test" {
		t.Fatalf("page = %+v, total = %d; want b/c and total 3", page, total)
	}
}
