package service

import (
	"context"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestZoneVerificationDoesNotActivateWithoutAuditedDefaultDNSSECKey(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dnssec-provisioning-audit")
	org := newOrg(t, svc, owner.ID, "dnssec-provisioning-audit-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "audit.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + "audit.example.test.": {zone.VerificationToken},
	}})
	if _, err := database.ExecContext(ctx, svc.store.DB(), database.TimeoutWrite, `DROP TABLE organization_audit`); err != nil {
		t.Fatalf("drop audit table for failure check: %v", err)
	}
	if _, err = svc.VerifyZone(ctx, org.ID, owner.ID, zone.ID); err == nil {
		t.Fatal("VerifyZone succeeded without an auditable default DNSSEC key")
	}
	stored, err := svc.store.ZoneByID(ctx, org.ID, zone.ID)
	if err != nil {
		t.Fatalf("ZoneByID after failed verification: %v", err)
	}
	if stored.Status != model.VerificationPending {
		t.Fatalf("zone status after failed DNSSEC provisioning = %q, want pending", stored.Status)
	}
	keys, err := svc.store.DNSSECKeysByZone(ctx, zone.ID)
	if err != nil || len(keys) != 0 {
		t.Fatalf("DNSSEC keys after failed audited provisioning = %+v, %v; want none", keys, err)
	}
}
