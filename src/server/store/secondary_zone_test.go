package store

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestImportedZonePersistsTransferNetworks(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "transfer-acl", "transfer-acl@example.test")
	org := makeOrg(t, s, "transfer-acl", owner.ID)
	want := []string{"192.0.2.53/32", "2001:db8::/48"}
	zone, err := s.ImportZone(ctx, model.Zone{
		OrgID: org.ID, Name: "acl.example.test.", Kind: "primary", AllowTransfer: want,
	}, nil)
	if err != nil {
		t.Fatalf("ImportZone: %v", err)
	}
	stored, err := s.ZoneByID(ctx, org.ID, zone.ID)
	if err != nil {
		t.Fatalf("ZoneByID: %v", err)
	}
	if len(stored.AllowTransfer) != len(want) {
		t.Fatalf("allow_transfer = %#v, want %#v", stored.AllowTransfer, want)
	}
	for index := range want {
		if stored.AllowTransfer[index] != want[index] {
			t.Fatalf("allow_transfer = %#v, want %#v", stored.AllowTransfer, want)
		}
	}
}

func TestReplaceSecondaryZoneCommitsSOARecordsAndTransferHistory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "secondary-snapshot", "secondary-snapshot@example.test")
	org := makeOrg(t, s, "secondary-snapshot", owner.ID)
	zone, err := s.ImportZone(ctx, model.Zone{
		OrgID: org.ID, Name: "secondary.example.test.", Kind: "secondary", Serial: 2026121500, SerialPolicy: "increment", DefaultTTL: 300,
	}, nil)
	if err != nil {
		t.Fatalf("ImportZone: %v", err)
	}
	zone.Serial = 2026121501
	zone.MName, zone.RName = "ns1.example.test.", "hostmaster.example.test."
	zone.Refresh, zone.Retry, zone.Expire = 3600, 600, 1209600
	zone.SOATTL, zone.MinimumTTL, zone.DefaultTTL = 300, 60, 300
	records := []model.Record{{
		OrgID: org.ID, ZoneID: zone.ID, Name: "www.secondary.example.test.", Type: "A", Class: "IN",
		TTL: 0, RData: "192.0.2.44", Healthy: true,
	}}
	if err := s.ReplaceSecondaryZone(ctx, zone, records); err != nil {
		t.Fatalf("ReplaceSecondaryZone: %v", err)
	}
	stored, err := s.ZoneByID(ctx, org.ID, zone.ID)
	if err != nil {
		t.Fatalf("ZoneByID: %v", err)
	}
	if stored.Kind != "secondary" || stored.Status != "pending" || stored.Serial != zone.Serial || stored.MName != zone.MName || stored.Refresh != zone.Refresh {
		t.Fatalf("stored secondary SOA = kind %q status %q serial %d mname %q refresh %d", stored.Kind, stored.Status, stored.Serial, stored.MName, stored.Refresh)
	}
	storedRecords, err := s.ListZoneRecords(ctx, org.ID, zone.ID)
	if err != nil || len(storedRecords) != 1 || storedRecords[0].Name != records[0].Name || storedRecords[0].RData != records[0].RData {
		t.Fatalf("stored records = %#v, %v", storedRecords, err)
	}
	versions, err := s.ListZoneVersions(ctx, org.ID, zone.ID)
	if err != nil || len(versions) != 2 || versions[0].Source != "transfer" || versions[0].Serial != zone.Serial {
		t.Fatalf("transfer history = %#v, %v", versions, err)
	}
}

func TestSecondaryTransferStatePersistsRetryAndSuccessClocks(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "secondary-state", "secondary-state@example.test")
	org := makeOrg(t, s, "secondary-state", owner.ID)
	zone, err := s.ImportZone(ctx, model.Zone{
		OrgID: org.ID, Name: "state.example.test.", Kind: "secondary", Primaries: []string{"192.0.2.53:53"},
	}, nil)
	if err != nil {
		t.Fatalf("ImportZone: %v", err)
	}
	if err := s.RecordSecondaryZoneTransfer(ctx, zone.ID, time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC), false, "master unavailable"); err != nil {
		t.Fatalf("record failed attempt: %v", err)
	}
	state, found, err := s.SecondaryZoneTransferState(ctx, zone.ID)
	if err != nil || !found || state.LastAttemptAt == nil || state.LastSuccessAt != nil || state.LastError != "master unavailable" {
		t.Fatalf("failed transfer state = %#v found=%t err=%v", state, found, err)
	}
	if err := s.RecordSecondaryZoneTransfer(ctx, zone.ID, time.Date(2026, 12, 15, 13, 1, 0, 0, time.UTC), true, ""); err != nil {
		t.Fatalf("record successful transfer: %v", err)
	}
	state, found, err = s.SecondaryZoneTransferState(ctx, zone.ID)
	if err != nil || !found || state.LastAttemptAt == nil || state.LastSuccessAt == nil || state.LastSuccessAt.After(*state.LastAttemptAt) || state.LastError != "" {
		t.Fatalf("successful transfer state = %#v found=%t err=%v", state, found, err)
	}
	if err := s.RequestSecondaryZoneTransfer(ctx, zone.ID); err != nil {
		t.Fatalf("RequestSecondaryZoneTransfer: %v", err)
	}
	state, found, err = s.SecondaryZoneTransferState(ctx, zone.ID)
	if err != nil || !found || state.LastAttemptAt == nil || state.LastSuccessAt == nil || !state.RefreshRequested {
		t.Fatalf("requested transfer state = %#v found=%t err=%v", state, found, err)
	}
	if err := s.RecordSecondaryZoneTransfer(ctx, zone.ID, time.Date(2026, 12, 15, 13, 2, 0, 0, time.UTC), false, "master unavailable"); err != nil {
		t.Fatalf("record requested transfer attempt: %v", err)
	}
	state, found, err = s.SecondaryZoneTransferState(ctx, zone.ID)
	if err != nil || !found || state.RefreshRequested {
		t.Fatalf("attempted transfer request state = %#v found=%t err=%v", state, found, err)
	}
	zones, err := s.ListSecondaryZones(ctx)
	if err != nil || len(zones) != 1 || zones[0].ID != zone.ID {
		t.Fatalf("ListSecondaryZones = %#v, %v", zones, err)
	}
}

func TestReplaceSecondaryZoneRejectsPrimaryAndInvalidRecords(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "secondary-reject", "secondary-reject@example.test")
	org := makeOrg(t, s, "secondary-reject", owner.ID)
	primary, err := s.ImportZone(ctx, model.Zone{
		OrgID: org.ID, Name: "primary.example.test.", Kind: "primary", Serial: 2026121500, SerialPolicy: "increment", DefaultTTL: 300,
	}, nil)
	if err != nil {
		t.Fatalf("ImportZone primary: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, primary.ID); err != nil {
		t.Fatalf("VerifyZone primary: %v", err)
	}
	primary.Serial = 2026121501
	if err := s.ReplaceSecondaryZone(ctx, primary, nil); err == nil {
		t.Fatal("ReplaceSecondaryZone accepted a primary")
	}

	secondary, err := s.ImportZone(ctx, model.Zone{
		OrgID: org.ID, Name: "secondary.example.test.", Kind: "secondary", Serial: 2026121500, SerialPolicy: "increment", DefaultTTL: 300,
	}, nil)
	if err != nil {
		t.Fatalf("ImportZone secondary: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, secondary.ID); err != nil {
		t.Fatalf("VerifyZone secondary: %v", err)
	}
	secondary.Serial = 2026121500
	invalid := model.Record{OrgID: org.ID, ZoneID: secondary.ID + 1, Name: "www.secondary.example.test.",
		Type: "A", Class: "IN", TTL: 300, RData: "192.0.2.44"}
	if err := s.ReplaceSecondaryZone(ctx, secondary, []model.Record{invalid}); err == nil {
		t.Fatal("ReplaceSecondaryZone accepted a record belonging to another zone")
	}
	stored, err := s.ZoneByID(ctx, org.ID, secondary.ID)
	if err != nil || stored.Serial != secondary.Serial || stored.Kind != "secondary" || stored.Status != "active" {
		t.Fatalf("secondary after rejected snapshot = %#v, %v", stored, err)
	}
}
