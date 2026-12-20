package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestOrgBootProfileStorageIsScopedAndProtectsReferencedProfiles(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "boot-profile-owner", "boot-profile-owner@example.test")
	otherOwner := makeUser(t, s, "boot-profile-other", "boot-profile-other@example.test")
	org := makeOrg(t, s, "boot-profile-org", owner.ID)
	otherOrg := makeOrg(t, s, "boot-profile-other-org", otherOwner.ID)

	profile, err := s.CreateOrgBootProfile(ctx, OrgBootProfile{
		OrgID: org.ID, Name: "UEFI network boot", AssetID: 17, Architecture: "amd64", Firmware: "uefi",
		BootSelection: json.RawMessage(`{"path":"bootx64.efi"}`), AccessPolicy: json.RawMessage(`{"mode":"inherit"}`),
	})
	if err != nil || profile.ID < 1 || !profile.Enabled || string(profile.BootSelection) != `{"path":"bootx64.efi"}` {
		t.Fatalf("CreateOrgBootProfile = %+v, error = %v", profile, err)
	}
	if _, err := s.OrgBootProfile(ctx, otherOrg.ID, profile.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org profile lookup error = %v, want not found", err)
	}
	if profiles, total, err := s.ListOrgBootProfiles(ctx, org.ID, 20, 0); err != nil || total != 1 || len(profiles) != 1 {
		t.Fatalf("ListOrgBootProfiles = %d items, total %d, error %v", len(profiles), total, err)
	}

	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.10", PoolEnd: "192.0.2.20",
		Relay: json.RawMessage(`{}`), ClientOptions: json.RawMessage(`{}`), DNSUpdatePolicy: json.RawMessage(`{}`), BootProfileID: &profile.ID,
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope with profile: %v", err)
	}
	if err := s.DeleteOrgBootProfile(ctx, org.ID, profile.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteOrgBootProfile referenced by scope = %v, want conflict", err)
	}
	scope.BootProfileID = nil
	if err := s.UpdateOrgDHCPScope(ctx, scope); err != nil {
		t.Fatalf("clear DHCP profile reference: %v", err)
	}
	if err := s.DeleteOrgBootProfile(ctx, org.ID, profile.ID); err != nil {
		t.Fatalf("DeleteOrgBootProfile after reference cleared: %v", err)
	}
}
