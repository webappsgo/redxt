package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/webappsgo/redxt/src/database"
)

func TestOrgDNSPoliciesAreScopedToTheirOrganization(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := database.EnsureOrgPoliciesSchema(ctx, s.DB()); err != nil {
		t.Fatalf("EnsureOrgPoliciesSchema: %v", err)
	}
	owner := makeUser(t, s, "policy-owner", "policy-owner@example.test")
	otherOwner := makeUser(t, s, "policy-other", "policy-other@example.test")
	org := makeOrg(t, s, "policy-org", owner.ID)
	otherOrg := makeOrg(t, s, "policy-other-org", otherOwner.ID)
	created, err := s.CreateOrgDNSPolicy(ctx, OrgDNSPolicy{
		OrgID: org.ID, Name: "deny-malware", Rules: json.RawMessage(`[ {"kind":"domain","value":"malware.example"} ]`),
		Scope: json.RawMessage(`{"zones":[3]}`),
	})
	if err != nil {
		t.Fatalf("CreateOrgDNSPolicy: %v", err)
	}
	if created.ID < 1 || created.OrgID != org.ID || len(created.Rules) == 0 {
		t.Fatalf("created policy = %#v", created)
	}
	if _, err := s.OrgDNSPolicyByID(ctx, otherOrg.ID, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org lookup error = %v, want not found", err)
	}
	updated := created
	updated.Description = "Updated"
	if err := s.UpdateOrgDNSPolicy(ctx, updated); err != nil {
		t.Fatalf("UpdateOrgDNSPolicy: %v", err)
	}
	if err := s.DeleteOrgDNSPolicy(ctx, org.ID, created.ID); err != nil {
		t.Fatalf("DeleteOrgDNSPolicy: %v", err)
	}
	if _, err := s.OrgDNSPolicyByID(ctx, org.ID, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted policy lookup error = %v, want not found", err)
	}
}
