package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/webappsgo/redxt/src/user"
)

func TestOrgBootProfilesEnforceMembershipPermissionsAndValidation(t *testing.T) {
	svc := newTestService(t)
	owner := newUser(t, svc, "bootprofileowner")
	member := newUser(t, svc, "bootprofilemember")
	other := newUser(t, svc, "bootprofileother")
	org := newOrg(t, svc, owner.ID, "boot-profile-team")
	addMember(t, svc, org, owner.ID, member, user.RoleViewer)

	input := OrgBootProfileInput{
		Name: "UEFI network boot", AssetID: 9, Architecture: "amd64", Firmware: "uefi",
		BootSelection: json.RawMessage(`{"path":"bootx64.efi"}`), AccessPolicy: json.RawMessage(`{}`),
	}
	profile, err := svc.CreateOrgBootProfile(context.Background(), org.ID, owner.ID, input)
	if err != nil || profile.ID < 1 || profile.OrgID != org.ID {
		t.Fatalf("CreateOrgBootProfile = %+v, error = %v", profile, err)
	}
	if _, err := svc.BootProfileForHTTPDelivery(context.Background(), profile.ID, net.ParseIP("203.0.113.9")); err != nil {
		t.Fatalf("unrestricted profile delivery: %v", err)
	}
	profile, err = svc.UpdateOrgBootProfile(context.Background(), org.ID, owner.ID, profile.ID, OrgBootProfilePatch{
		AccessPolicy: json.RawMessage(`{"cidrs":["192.168.8.0/24"]}`),
	})
	if err != nil {
		t.Fatalf("restrict profile delivery: %v", err)
	}
	if _, err := svc.BootProfileForHTTPDelivery(context.Background(), profile.ID, net.ParseIP("192.168.8.22")); err != nil {
		t.Fatalf("allowed profile source: %v", err)
	}
	if _, err := svc.BootProfileForHTTPDelivery(context.Background(), profile.ID, net.ParseIP("192.168.9.22")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("blocked profile source error = %v, want not found", err)
	}
	if _, err := svc.OrgBootProfile(context.Background(), org.ID, member.ID, profile.ID); err != nil {
		t.Fatalf("OrgBootProfile for member: %v", err)
	}
	if _, err := svc.OrgBootProfile(context.Background(), org.ID, other.ID, profile.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign OrgBootProfile error = %v, want not found", err)
	}
	if _, err := svc.UpdateOrgBootProfile(context.Background(), org.ID, member.ID, profile.ID, OrgBootProfilePatch{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member update error = %v, want forbidden", err)
	}
	if _, err := svc.CreateOrgBootProfile(context.Background(), org.ID, owner.ID, OrgBootProfileInput{
		Name: "Invalid", AssetID: 10, Architecture: "mips", Firmware: "uefi",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid architecture error = %v, want validation", err)
	}
	if _, err := svc.CreateOrgBootProfile(context.Background(), org.ID, owner.ID, OrgBootProfileInput{
		Name: "Invalid access policy", AssetID: 10, Architecture: "amd64", Firmware: "uefi",
		AccessPolicy: json.RawMessage(`{"cidrs":["not-a-network"]}`),
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid access policy error = %v, want validation", err)
	}
	for _, selection := range []string{
		`{"path":"../boot.efi"}`,
		`{"path":"/boot.efi"}`,
		`{"path":"dir\\boot.efi"}`,
		`{"path":"boot.efi","path":"other.efi"}`,
	} {
		if _, err := svc.CreateOrgBootProfile(context.Background(), org.ID, owner.ID, OrgBootProfileInput{
			Name: "Invalid boot path", AssetID: 10, Architecture: "amd64", Firmware: "uefi",
			BootSelection: json.RawMessage(selection),
		}); !errors.Is(err, ErrValidation) {
			t.Errorf("invalid boot selection %s error = %v, want validation", selection, err)
		}
	}
	if items, total, err := svc.ListOrgBootProfiles(context.Background(), org.ID, member.ID, 20, 0); err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("ListOrgBootProfiles = %d items, total %d, error %v", len(items), total, err)
	}
}
