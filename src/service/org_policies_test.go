package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/user"
)

func TestNormalizeOrgDNSPolicyRequiresValidRuleAndScopeDocuments(t *testing.T) {
	name := "deny-malware"
	item, err := normalizeOrgDNSPolicy(7, OrgDNSPolicyInput{
		Name: &name, Rules: json.RawMessage(`[{"kind":"domain","value":"malware.example"}]`),
		Scope: json.RawMessage(`{"zones":[3]}`),
	})
	if err != nil {
		t.Fatalf("normalizeOrgDNSPolicy: %v", err)
	}
	if item.OrgID != 7 || item.Name != name {
		t.Fatalf("normalized policy = %#v", item)
	}
	for _, invalid := range []OrgDNSPolicyInput{
		{Rules: json.RawMessage(`[]`)},
		{Name: &name, Rules: json.RawMessage(`{}`)},
		{Name: &name, Rules: json.RawMessage(`[]`), Scope: json.RawMessage(`[]`)},
	} {
		if _, err := normalizeOrgDNSPolicy(7, invalid); err == nil {
			t.Fatalf("normalizeOrgDNSPolicy(%#v) succeeded, want validation error", invalid)
		}
	}
}

func TestOrgDNSPolicyLifecycleAndRoleChecks(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if err := database.EnsureOrgPoliciesSchema(ctx, svc.store.DB()); err != nil {
		t.Fatalf("EnsureOrgPoliciesSchema: %v", err)
	}
	owner := newUser(t, svc, "dns-policy-owner")
	org := newOrg(t, svc, owner.ID, "dns-policy-org")
	name := "default"
	created, err := svc.CreateOrgDNSPolicy(ctx, org.ID, owner.ID, OrgDNSPolicyInput{
		Name: &name, Rules: json.RawMessage(`[]`), Scope: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("CreateOrgDNSPolicy: %v", err)
	}
	got, err := svc.OrgDNSPolicy(ctx, org.ID, owner.ID, created.ID)
	if err != nil || got.ID != created.ID {
		t.Fatalf("OrgDNSPolicy = %#v, %v", got, err)
	}
	editor := newUser(t, svc, "dns-policy-editor")
	addMember(t, svc, org, owner.ID, editor, user.RoleEditor)
	if _, err := svc.CreateOrgDNSPolicy(ctx, org.ID, editor.ID, OrgDNSPolicyInput{Name: &name}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("editor CreateOrgDNSPolicy error = %v, want forbidden", err)
	}
	description := "changed"
	updated, err := svc.UpdateOrgDNSPolicy(ctx, org.ID, owner.ID, created.ID, OrgDNSPolicyPatch{Description: &description})
	if err != nil || updated.Description != description {
		t.Fatalf("UpdateOrgDNSPolicy = %#v, %v", updated, err)
	}
	if err := svc.DeleteOrgDNSPolicy(ctx, org.ID, owner.ID, created.ID); err != nil {
		t.Fatalf("DeleteOrgDNSPolicy: %v", err)
	}
}
