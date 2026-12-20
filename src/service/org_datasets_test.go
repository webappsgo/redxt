package service

import (
	"context"
	"errors"
	"testing"

	"github.com/webappsgo/redxt/src/user"
)

func TestOrgDatasetPermissionsAndValidation(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dataset-owner")
	viewer := newUser(t, svc, "dataset-viewer")
	org, err := svc.CreateOrg(ctx, owner.ID, CreateOrgInput{Slug: "dataset-team", Name: "Dataset Team"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if err = svc.store.AddMember(ctx, org.ID, viewer.ID, string(user.RoleViewer)); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	zone, err := svc.CreateOrgDataZone(ctx, org.ID, owner.ID, OrgDataZoneInput{Dataset: "inventory", Name: "Inventory", Zone: "data.example"})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	if _, err = svc.CreateOrgDataZone(ctx, org.ID, viewer.ID, OrgDataZoneInput{Dataset: "blocked", Name: "Blocked", Zone: "blocked.example"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer dataset creation error = %v, want forbidden", err)
	}
	if _, err = svc.CreateOrgDatasetRecord(ctx, org.ID, viewer.ID, zone.ID, OrgDatasetRecordInput{Key: "k", Value: "v"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer record creation error = %v, want forbidden", err)
	}
	if _, err = svc.CreateOrgDataZone(ctx, org.ID, owner.ID, OrgDataZoneInput{Dataset: "Invalid ID", Name: "Bad", Zone: "bad.example"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid dataset error = %v, want validation", err)
	}
}
