package service

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/webappsgo/redxt/src/server/store"
)

func TestValidateOrgDHCPScopeDNSUpdatePolicyRejectsInvalidContracts(t *testing.T) {
	svc := newTestService(t)
	for _, raw := range []string{
		`{"unknown":true}`,
		`{"enabled":true}`,
		`{"enabled":true,"forward_zone_id":1,"ttl":59}`,
		`{"enabled":true,"forward_zone_id":1,"update_forward":false}`,
		`{"enabled":true,"forward_zone_id":1,"update_forward":false,"update_reverse":true}`,
		`{"enabled":false,"domain_suffix":"Example.com."}`,
	} {
		t.Run(raw, func(t *testing.T) {
			item := store.OrgDHCPScope{OrgID: 1, DNSUpdatePolicy: json.RawMessage(raw)}
			if err := svc.validateOrgDHCPScopeDNSUpdatePolicy(context.Background(), &item); !errors.Is(err, ErrValidation) {
				t.Fatalf("validateOrgDHCPScopeDNSUpdatePolicy(%s) error = %v, want validation error", raw, err)
			}
		})
	}
}

func TestValidateOrgDHCPScopeDNSUpdatePolicyPreservesDisabledDefault(t *testing.T) {
	svc := newTestService(t)
	item := store.OrgDHCPScope{OrgID: 1, DNSUpdatePolicy: json.RawMessage(`{}`)}
	if err := svc.validateOrgDHCPScopeDNSUpdatePolicy(context.Background(), &item); err != nil {
		t.Fatalf("validateOrgDHCPScopeDNSUpdatePolicy: %v", err)
	}
	if string(item.DNSUpdatePolicy) != `{}` {
		t.Fatalf("disabled policy normalized to %s, want {}", item.DNSUpdatePolicy)
	}
}

func TestValidateOrgDHCPScopeDNSUpdatePolicyPreservesExplicitFalse(t *testing.T) {
	svc := newTestService(t)
	item := store.OrgDHCPScope{OrgID: 1, DNSUpdatePolicy: json.RawMessage(`{"enabled":false,"update_forward":false,"remove_on_release":false}`)}
	if err := svc.validateOrgDHCPScopeDNSUpdatePolicy(context.Background(), &item); err != nil {
		t.Fatalf("validateOrgDHCPScopeDNSUpdatePolicy: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(item.DNSUpdatePolicy, &got); err != nil {
		t.Fatalf("decode normalized policy: %v", err)
	}
	if got["ttl"] != float64(300) || got["update_forward"] != false || got["remove_on_release"] != false {
		t.Fatalf("normalized policy = %s, expected TTL 300 and explicit false values", item.DNSUpdatePolicy)
	}
}

func TestValidateOrgDHCPScopeDNSUpdatePolicyUsesUserOwnedZone(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dhcp-dns-policy-owner")
	org := newOrg(t, svc, owner.ID, "dhcp-dns-policy-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err := svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	item := store.OrgDHCPScope{
		OrgID:           org.ID,
		DNSUpdatePolicy: json.RawMessage(`{"enabled":true,"forward_zone_id":` + strconv.FormatInt(zone.ID, 10) + `}`),
	}
	if err := svc.validateOrgDHCPScopeDNSUpdatePolicy(ctx, &item); err != nil {
		t.Fatalf("validateOrgDHCPScopeDNSUpdatePolicy: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(item.DNSUpdatePolicy, &got); err != nil {
		t.Fatalf("decode normalized policy: %v", err)
	}
	if got["domain_suffix"] != "example.test." || got["ttl"] != float64(300) {
		t.Fatalf("normalized policy = %s, want apex suffix and TTL default", item.DNSUpdatePolicy)
	}
}
