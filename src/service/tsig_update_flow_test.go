package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestApplyTSIGUpdateEnforcesGrantAndPersistsRFCPrerequisiteResult(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "rfc2136owner")
	org := newOrg(t, svc, owner.ID, "rfc2136org")
	zoneID := newZone(t, svc, org.ID, "example.test.")
	if _, err := svc.store.DB().ExecContext(ctx,
		`UPDATE zones SET status = 'active', serial = 1, serial_policy = 'increment', verified_at = CURRENT_TIMESTAMP WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.CreateRecord(ctx, model.Record{
		OrgID: org.ID, ZoneID: zoneID, Name: "host.example.test.", Type: "A",
		Class: "IN", TTL: 60, RData: "192.0.2.10", Healthy: true,
	}); err != nil {
		t.Fatal(err)
	}
	created, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "update.example.test", "hmac-sha256", []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"update"}, Names: []string{"host.example.test."}, Types: []string{"A"},
	}}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := tsigUpdateMessage(t, "host.example.test.", "192.0.2.10", "192.0.2.11")
	rcode, err := ApplyTSIGUpdate(ctx, svc.store, "UPDATE.example.test.", request, time.Now().UTC())
	if err != nil || rcode != mdns.RcodeSuccess {
		t.Fatalf("ApplyTSIGUpdate() = rcode %d, error %v", rcode, err)
	}
	records, err := svc.store.ListZoneRecords(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].RData != "192.0.2.11" {
		t.Fatalf("records after update = %#v", records)
	}

	unauthorized := new(mdns.Msg)
	unauthorized.SetUpdate("example.test.")
	unauthorized.Ns = []mdns.RR{tsigFlowRR(t, "other.example.test. 60 IN A 192.0.2.12")}
	rcode, err = ApplyTSIGUpdate(ctx, svc.store, "update.example.test.", unauthorized, time.Now().UTC())
	if err != nil || rcode != mdns.RcodeRefused {
		t.Fatalf("out-of-grant update = rcode %d, error %v; want REFUSED per RFC 3007", rcode, err)
	}
	audits, err := svc.store.ListOrgAudit(ctx, org.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	var deniedAuditFound bool
	for _, audit := range audits {
		if audit.Event != store.EventDNSUpdateAttempt || audit.ActorType != model.ActorTSIG || audit.ActorID != created.Key.ID {
			continue
		}
		var details struct {
			RCode  int    `json:"rcode"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal([]byte(audit.Details), &details); err != nil {
			t.Fatal(err)
		}
		if details.RCode == mdns.RcodeRefused && details.Reason == "not_authorized" {
			deniedAuditFound = true
			break
		}
	}
	if !deniedAuditFound {
		t.Fatal("out-of-grant update was not attributed to the TSIG key in the audit trail")
	}

	failedPrerequisite := tsigUpdateMessage(t, "host.example.test.", "192.0.2.99", "192.0.2.13")
	rcode, err = ApplyTSIGUpdate(ctx, svc.store, created.Key.Name+".", failedPrerequisite, time.Now().UTC())
	if err != nil || rcode != mdns.RcodeNXRrset {
		t.Fatalf("failed prerequisite = rcode %d, error %v", rcode, err)
	}
	records, err = svc.store.ListZoneRecords(ctx, org.ID, zoneID)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].RData != "192.0.2.11" {
		t.Fatalf("failed prerequisite changed records = %#v", records)
	}
}

func TestApplyTSIGUpdateForwardsSecondaryToConfiguredMaster(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "rfc2136secondary")
	org := newOrg(t, svc, owner.ID, "rfc2136secondaryorg")
	zoneID := newZone(t, svc, org.ID, "example.test.")
	if _, err := svc.store.DB().ExecContext(ctx,
		`UPDATE zones SET kind = 'secondary', status = 'active', verified_at = CURRENT_TIMESTAMP, primaries = ? WHERE id = ?`,
		`["192.0.2.53:53"]`, zoneID); err != nil {
		t.Fatal(err)
	}
	created, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "secondary-update.example.test", "hmac-sha256", []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"update"}, Names: []string{"host.example.test."}, Types: []string{"A"},
	}}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := tsigUpdateMessage(t, "host.example.test.", "192.0.2.10", "192.0.2.11")
	forwarded := false
	rcode, err := ApplyTSIGUpdate(ctx, svc.store, created.Key.Name, request, time.Now().UTC(), func(_ context.Context, zone model.Zone, key model.TSIGKey, got *mdns.Msg) (int, error) {
		forwarded = true
		if zone.Kind != "secondary" || zone.ID != zoneID || len(zone.Primaries) != 1 || zone.Primaries[0] != "192.0.2.53:53" {
			t.Errorf("forwarded zone = %#v", zone)
		}
		if key.ID != created.Key.ID || got.Opcode != mdns.OpcodeUpdate || len(got.Ns) != len(request.Ns) {
			t.Errorf("forwarded key/update = key %d, message %#v", key.ID, got)
		}
		return mdns.RcodeSuccess, nil
	})
	if err != nil || rcode != mdns.RcodeSuccess || !forwarded {
		t.Fatalf("ApplyTSIGUpdate secondary = rcode %d, forwarded %t, error %v", rcode, forwarded, err)
	}
	audits, err := svc.store.ListOrgAudit(ctx, org.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, audit := range audits {
		if audit.Event != store.EventDNSUpdateAttempt || audit.ActorID != created.Key.ID {
			continue
		}
		var details struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal([]byte(audit.Details), &details); err != nil {
			t.Fatal(err)
		}
		if details.Reason == "secondary_forwarded" {
			found = true
		}
	}
	if !found {
		t.Fatal("forwarded secondary UPDATE was not audited")
	}

	rcode, err = ApplyTSIGUpdate(ctx, svc.store, created.Key.Name, request, time.Now().UTC())
	if err != nil || rcode != mdns.RcodeServerFailure {
		t.Fatalf("secondary UPDATE without a forwarder = rcode %d, error %v; want SERVFAIL", rcode, err)
	}
	forwardErr := errors.New("master unavailable")
	rcode, err = ApplyTSIGUpdate(ctx, svc.store, created.Key.Name, request, time.Now().UTC(), func(context.Context, model.Zone, model.TSIGKey, *mdns.Msg) (int, error) {
		return mdns.RcodeSuccess, forwardErr
	})
	if err != forwardErr || rcode != mdns.RcodeServerFailure {
		t.Fatalf("secondary UPDATE with a failed forwarder = rcode %d, error %v; want SERVFAIL and the forwarding error", rcode, err)
	}
	audits, err = svc.store.ListOrgAudit(ctx, org.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	forwardFailures := 0
	for _, audit := range audits {
		if audit.Event != store.EventDNSUpdateAttempt || audit.ActorID != created.Key.ID {
			continue
		}
		var details struct {
			RCode  int    `json:"rcode"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal([]byte(audit.Details), &details); err != nil {
			t.Fatal(err)
		}
		if details.Reason == "secondary_forward_failed" && details.RCode == mdns.RcodeServerFailure {
			forwardFailures++
		}
	}
	if forwardFailures != 2 {
		t.Fatalf("audited secondary forwarding failures = %d, want 2", forwardFailures)
	}
}

func tsigUpdateMessage(t *testing.T, owner, prerequisiteAddress, newAddress string) *mdns.Msg {
	t.Helper()
	message := new(mdns.Msg)
	message.SetUpdate("example.test.")
	message.Answer = []mdns.RR{tsigFlowRR(t, owner+" 0 IN A "+prerequisiteAddress)}
	message.Ns = []mdns.RR{
		&mdns.ANY{Hdr: mdns.RR_Header{Name: owner, Rrtype: mdns.TypeA, Class: mdns.ClassANY}},
		tsigFlowRR(t, owner+" 120 IN A "+newAddress),
	}
	return message
}

func tsigFlowRR(t *testing.T, value string) mdns.RR {
	t.Helper()
	record, err := mdns.NewRR(value)
	if err != nil {
		t.Fatal(err)
	}
	return record
}
