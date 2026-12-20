package service

import (
	"context"
	"testing"

	"github.com/webappsgo/redxt/src/user"
)

func TestZoneHistoryReadAndRestoreRolePolicy(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "historyowner")
	member := newUser(t, svc, "historymember")
	org := newOrg(t, svc, owner.ID, "historyorg")
	addMember(t, svc, org, owner.ID, member, user.RoleViewer)
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "history.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	initial, err := svc.ZoneHistory(ctx, org.ID, member.ID, zone.ID)
	if err != nil || len(initial) != 1 {
		t.Fatalf("initial history = %d versions, %v; want one", len(initial), err)
	}
	if initial[0].Summary == "" {
		t.Fatal("initial version has no addition summary")
	}
	if _, err = svc.CreateZoneRecord(ctx, org.ID, owner.ID, zone.ID, RecordInput{
		Name: "www", Type: "A", RData: "192.0.2.20",
	}); err != nil {
		t.Fatalf("CreateZoneRecord: %v", err)
	}
	versions, err := svc.ZoneHistory(ctx, org.ID, member.ID, zone.ID)
	if err != nil || len(versions) != 2 {
		t.Fatalf("updated history = %d versions, %v; want two", len(versions), err)
	}
	old, err := svc.ZoneVersion(ctx, org.ID, member.ID, zone.ID, initial[0].ID)
	if err != nil || old.Content == "" || old.Diff == "" {
		t.Fatalf("read initial version = content %d bytes, diff %d bytes, %v", len(old.Content), len(old.Diff), err)
	}
	if _, err = svc.RestoreZoneVersion(ctx, org.ID, member.ID, zone.ID, old.ID); err != ErrForbidden {
		t.Fatalf("member restore error = %v, want forbidden", err)
	}
	if _, err = svc.RestoreZoneVersion(ctx, org.ID, owner.ID, zone.ID, old.ID); err != nil {
		t.Fatalf("owner restore: %v", err)
	}
	latest, err := svc.ZoneHistory(ctx, org.ID, owner.ID, zone.ID)
	if err != nil || len(latest) != 3 {
		t.Fatalf("post-restore history = %d versions, %v; want three", len(latest), err)
	}
	if _, err = svc.RestoreZoneVersion(ctx, org.ID, owner.ID, zone.ID, old.ID); err != nil {
		t.Fatalf("repeat restore: %v", err)
	}
	latest, err = svc.ZoneHistory(ctx, org.ID, owner.ID, zone.ID)
	if err != nil || len(latest) != 3 {
		t.Fatalf("no-op restore history = %d versions, %v; want no duplicate", len(latest), err)
	}
	if _, err = svc.ZoneVersion(ctx, org.ID, member.ID, zone.ID, versions[0].ID+1000000); err != ErrNotFound {
		t.Fatalf("foreign/nonexistent version error = %v, want not found", err)
	}
}

func TestZonePrimaryServersPersistAndUpdate(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "primaryserversowner")
	org := newOrg(t, svc, owner.ID, "primaryserversorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{
		Name: "secondary.example.test", Kind: "secondary", Primaries: []string{"192.0.2.53"},
		AlsoNotify: []string{"192.168.4.10:5300"},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if len(zone.Primaries) != 1 || zone.Primaries[0] != "192.0.2.53:53" {
		t.Fatalf("created zone primaries = %#v", zone.Primaries)
	}
	if zone.Serial != 0 {
		t.Fatalf("new secondary zone serial = %d, want zero until its first master transfer", zone.Serial)
	}
	if len(zone.AlsoNotify) != 1 || zone.AlsoNotify[0] != "192.168.4.10:5300" {
		t.Fatalf("created zone also_notify = %#v", zone.AlsoNotify)
	}
	updated, err := svc.UpdateZone(ctx, org.ID, owner.ID, zone.ID, ZoneInput{View: "internal"})
	if err != nil {
		t.Fatalf("UpdateZone without primary changes: %v", err)
	}
	if len(updated.Primaries) != 1 || updated.Primaries[0] != "192.0.2.53:53" {
		t.Fatalf("updated zone primaries = %#v", updated.Primaries)
	}
	if len(updated.AlsoNotify) != 1 || updated.AlsoNotify[0] != "192.168.4.10:5300" {
		t.Fatalf("updated zone also_notify = %#v", updated.AlsoNotify)
	}
}
