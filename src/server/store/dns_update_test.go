package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	redns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestApplyDNSUpdateCommitsZoneRecordsAndHistoryTogether(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	account := makeUser(t, store, "dnsupdate", "dnsupdate@example.test")
	org := makeOrg(t, store, "dnsupdate", account.ID)
	zoneID := makeZone(t, store, org.ID, "example.test.")
	if _, err := store.DB().ExecContext(ctx,
		`UPDATE zones SET status = 'active', serial = 1, serial_policy = 'increment', verified_at = CURRENT_TIMESTAMP WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRecord(ctx, model.Record{
		OrgID: org.ID, ZoneID: zoneID, Name: "host.example.test.", Type: "A",
		Class: "IN", TTL: 60, RData: "192.0.2.10", Healthy: true,
	}); err != nil {
		t.Fatal(err)
	}
	zoneBefore, err := store.ZoneByID(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	update := parseStoreUpdate(t, "example.test.", []mdns.RR{
		storeUpdateRR(t, "host.example.test. 0 IN A 192.0.2.10"),
	}, []mdns.RR{
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.test.", Rrtype: mdns.TypeA, Class: mdns.ClassANY}},
		storeUpdateRR(t, "host.example.test. 120 IN A 192.0.2.11"),
	})
	rcode, changed, err := store.ApplyDNSUpdate(ctx, org.ID, zoneID, update, 700)
	if err != nil || rcode != mdns.RcodeSuccess || !changed {
		t.Fatalf("ApplyDNSUpdate() = rcode %d, changed %v, error %v", rcode, changed, err)
	}
	records, err := store.ListZoneRecords(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].RData != "192.0.2.11" || records[0].TTL != 120 {
		t.Fatalf("stored records after update = %#v", records)
	}
	zoneAfter, err := store.ZoneByID(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if zoneAfter.Serial != zoneBefore.Serial+1 {
		t.Fatalf("zone serial = %d, want %d", zoneAfter.Serial, zoneBefore.Serial+1)
	}
	versions, err := store.ListZoneVersions(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 {
		t.Fatalf("zone versions = %d, want initial and update versions", len(versions))
	}
	var versionSource string
	if err := store.DB().QueryRowContext(ctx,
		`SELECT source FROM zone_versions WHERE zone_id = ? ORDER BY id DESC LIMIT 1`, zoneID).Scan(&versionSource); err != nil {
		t.Fatal(err)
	}
	if versionSource != "rfc2136" {
		t.Fatalf("zone version source = %q, want rfc2136", versionSource)
	}
	audits, err := store.ListOrgAudit(ctx, org.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) == 0 || audits[0].Event != EventDNSUpdateAttempt || audits[0].ActorType != model.ActorTSIG ||
		audits[0].ActorID != 700 || audits[0].TargetID != zoneID {
		t.Fatalf("RFC 2136 audit attribution = %#v", audits)
	}
}

func TestApplyDNSUpdateFailedPrerequisiteLeavesZoneUnchanged(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	account := makeUser(t, store, "dnsupdatefail", "dnsupdatefail@example.test")
	org := makeOrg(t, store, "dnsupdatefail", account.ID)
	zoneID := makeZone(t, store, org.ID, "example.test.")
	if _, err := store.DB().ExecContext(ctx,
		`UPDATE zones SET status = 'active', serial = 1, serial_policy = 'increment', verified_at = CURRENT_TIMESTAMP WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRecord(ctx, model.Record{
		OrgID: org.ID, ZoneID: zoneID, Name: "host.example.test.", Type: "A",
		Class: "IN", TTL: 60, RData: "192.0.2.10", Healthy: true,
	}); err != nil {
		t.Fatal(err)
	}
	zoneBefore, err := store.ZoneByID(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	update := parseStoreUpdate(t, "example.test.", []mdns.RR{
		storeUpdateRR(t, "host.example.test. 0 IN A 192.0.2.99"),
	}, []mdns.RR{storeUpdateRR(t, "other.example.test. 120 IN A 192.0.2.20")})
	rcode, changed, err := store.ApplyDNSUpdate(ctx, org.ID, zoneID, update, 701)
	if err != nil || rcode != mdns.RcodeNXRrset || changed {
		t.Fatalf("ApplyDNSUpdate() = rcode %d, changed %v, error %v", rcode, changed, err)
	}
	records, err := store.ListZoneRecords(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].RData != "192.0.2.10" {
		t.Fatalf("records changed after failed prerequisite: %#v", records)
	}
	zoneAfter, err := store.ZoneByID(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	versions, err := store.ListZoneVersions(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if zoneAfter.Serial != zoneBefore.Serial || len(versions) != 1 {
		t.Fatalf("failed prerequisite changed zone metadata: serial %d, versions %d", zoneAfter.Serial, len(versions))
	}
	audits, err := store.ListOrgAudit(ctx, org.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) == 0 || audits[0].Event != EventDNSUpdateAttempt || audits[0].ActorType != model.ActorTSIG ||
		audits[0].ActorID != 701 || audits[0].TargetID != zoneID {
		t.Fatalf("failed RFC 2136 audit attribution = %#v", audits)
	}
	var details struct {
		RCode   int  `json:"rcode"`
		Changed bool `json:"changed"`
	}
	if err := json.Unmarshal([]byte(audits[0].Details), &details); err != nil {
		t.Fatal(err)
	}
	if details.RCode != mdns.RcodeNXRrset || details.Changed {
		t.Fatalf("failed update audit details = %#v", details)
	}
}

func TestApplyDNSUpdatePersistsForwardSOAUpdate(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	account := makeUser(t, store, "dnsupdatesoa", "dnsupdatesoa@example.test")
	org := makeOrg(t, store, "dnsupdatesoa", account.ID)
	zoneID := makeZone(t, store, org.ID, "example.test.")
	if _, err := store.DB().ExecContext(ctx,
		`UPDATE zones SET status = 'active', serial = 1, serial_policy = 'increment', verified_at = CURRENT_TIMESTAMP WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRecord(ctx, model.Record{
		OrgID: org.ID, ZoneID: zoneID, Name: "www.example.test.", Type: "A",
		Class: "IN", TTL: 60, RData: "192.0.2.80", Healthy: true,
	}); err != nil {
		t.Fatal(err)
	}
	zone, err := store.ZoneByID(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	update := parseStoreUpdate(t, zone.Name, nil, []mdns.RR{
		storeUpdateRR(t, "example.test. 301 IN SOA ns2.example.test. hostmaster2.example.test. 5 3601 601 1209601 300"),
	})
	rcode, changed, err := store.ApplyDNSUpdate(ctx, org.ID, zoneID, update, 702)
	if err != nil || rcode != mdns.RcodeSuccess || !changed {
		t.Fatalf("ApplyDNSUpdate(SOA) = rcode %d, changed %v, error %v", rcode, changed, err)
	}
	updatedZone, err := store.ZoneByID(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if updatedZone.Serial != 5 || updatedZone.MName != "ns2.example.test." || updatedZone.RName != "hostmaster2.example.test." ||
		updatedZone.Refresh != 3601 || updatedZone.Retry != 601 || updatedZone.Expire != 1209601 ||
		updatedZone.MinimumTTL != 300 || updatedZone.SOATTL != 301 {
		t.Fatalf("zone after RFC 2136 SOA update = %#v", updatedZone)
	}
	versions, err := store.ListZoneVersions(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0].Serial != 5 {
		t.Fatalf("SOA update history = %#v", versions)
	}
	version, err := store.ZoneVersion(ctx, org.ID, zoneID, versions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(version.Content, "example.test. 301 IN SOA ns2.example.test. hostmaster2.example.test. 5 3601 601 1209601 300") {
		t.Fatalf("SOA update snapshot = %q", version.Content)
	}
}

func parseStoreUpdate(t *testing.T, zone string, prerequisites, operations []mdns.RR) redns.UpdateRequest {
	t.Helper()
	message := new(mdns.Msg)
	message.SetUpdate(zone)
	message.Answer = prerequisites
	message.Ns = operations
	update, rcode, err := redns.ParseUpdateRequest(message)
	if err != nil || rcode != mdns.RcodeSuccess {
		t.Fatalf("ParseUpdateRequest() = rcode %d, error %v", rcode, err)
	}
	return update
}

func storeUpdateRR(t *testing.T, value string) mdns.RR {
	t.Helper()
	record, err := mdns.NewRR(value)
	if err != nil {
		t.Fatal(err)
	}
	return record
}
