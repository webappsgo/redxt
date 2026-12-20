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
	"github.com/webappsgo/redxt/src/user"
)

func TestGSSTSIGIdentityLifecycleAndScopedGrants(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "gss-owner")
	org := newOrg(t, svc, owner.ID, "gss-org")
	principal := "host/dns01.example.test@EXAMPLE.TEST"
	grants := []TSIGGrant{{Zone: "example.test.", Actions: []string{"update"}, Names: []string{"dhcp.example.test."}, Types: []string{"A", "AAAA"}}}

	identity, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, principal, "EXAMPLE.TEST", grants)
	if err != nil {
		t.Fatalf("CreateGSSTSIGIdentity: %v", err)
	}
	if identity.ID == 0 || identity.Principal != principal || identity.Realm != "EXAMPLE.TEST" || !identity.Enabled {
		t.Fatalf("created GSS-TSIG identity = %+v", identity)
	}
	resolved, err := svc.store.GSSTSIGIdentityByPrincipal(ctx, org.ID, principal)
	if err != nil || resolved.ID != identity.ID {
		t.Fatalf("enabled principal lookup = %+v, %v", resolved, err)
	}
	principalOnly, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, "host/dns02.example.test", "EXAMPLE.TEST", grants)
	if err != nil {
		t.Fatalf("CreateGSSTSIGIdentity with separate realm: %v", err)
	}
	peerResolved, err := svc.store.GSSTSIGIdentityByPeerName(ctx, org.ID, "host/dns02.example.test@EXAMPLE.TEST")
	if err != nil || peerResolved.ID != principalOnly.ID {
		t.Fatalf("GSS-API peer name lookup = %+v, %v", peerResolved, err)
	}
	for _, peerName := range []string{
		"host/dns01.example.test@OTHER.TEST",
		"host/dns02.example.test@OTHER.TEST",
	} {
		if _, err := svc.store.GSSTSIGIdentityByPeerName(ctx, org.ID, peerName); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("cross-realm peer %q lookup = %v; want not found", peerName, err)
		}
	}
	if _, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, "host/dns03.example.test@OTHER.TEST", "EXAMPLE.TEST", grants); !errors.Is(err, ErrValidation) {
		t.Errorf("identity with mismatched embedded realm = %v; want validation failure", err)
	}
	if _, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, "host/dns04.example.test", "", grants); !errors.Is(err, ErrValidation) {
		t.Errorf("identity with no realm = %v; want validation failure", err)
	}
	if _, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, principal, "EXAMPLE.TEST", grants); err != ErrConflict {
		t.Fatalf("duplicate principal create = %v, want conflict", err)
	}
	if _, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, "host/dns02@example.test", "EXAMPLE.TEST", []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"transfer"},
	}}); err == nil {
		t.Fatal("GSS-TSIG identity accepted non-update grant")
	}
	updated, err := svc.UpdateGSSTSIGIdentity(ctx, org.ID, owner.ID, identity.ID, "EXAMPLE.TEST", grants, false)
	if err != nil || updated.Enabled {
		t.Fatalf("disable GSS-TSIG identity = %+v, %v", updated, err)
	}
	if _, err := svc.store.GSSTSIGIdentityByPrincipal(ctx, org.ID, principal); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled principal lookup = %v, want not found", err)
	}
	viewer := newUser(t, svc, "gss-viewer")
	addMember(t, svc, org, owner.ID, viewer, user.RoleViewer)
	if _, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, viewer.ID, "host/dns03@EXAMPLE.TEST", "EXAMPLE.TEST", grants); err != ErrForbidden {
		t.Fatalf("viewer create = %v, want forbidden", err)
	}
}

func TestApplyGSSTSIGUpdateResolvesPeerIdentityAndAuditsDenial(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "gss-update-owner")
	org := newOrg(t, svc, owner.ID, "gss-update-org")
	zoneID := newZone(t, svc, org.ID, "example.test.")
	if _, err := svc.store.DB().ExecContext(ctx,
		`UPDATE zones SET status = 'active', serial = 1, serial_policy = 'increment', verified_at = CURRENT_TIMESTAMP WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	identity, err := svc.CreateGSSTSIGIdentity(ctx, org.ID, owner.ID, "host/dhcp01.example.test", "EXAMPLE.TEST", []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"update"}, Names: []string{"dhcp.example.test."}, Types: []string{"A"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	request := new(mdns.Msg)
	request.SetUpdate("example.test.")
	request.Ns = []mdns.RR{tsigFlowRR(t, "dhcp.example.test. 60 IN A 192.0.2.30")}
	rcode, err := ApplyGSSTSIGUpdate(ctx, svc.store, "host/dhcp01.example.test@EXAMPLE.TEST", request, time.Now().UTC())
	if err != nil || rcode != mdns.RcodeSuccess {
		t.Fatalf("authorized GSS-TSIG UPDATE = rcode %d, error %v", rcode, err)
	}
	records, err := svc.store.ListZoneRecords(ctx, org.ID, zoneID)
	if err != nil || len(records) != 1 || records[0].RData != "192.0.2.30" {
		t.Fatalf("records after GSS-TSIG update = %#v, error %v", records, err)
	}
	denied := new(mdns.Msg)
	denied.SetUpdate("example.test.")
	denied.Ns = []mdns.RR{tsigFlowRR(t, "outside.example.test. 60 IN A 192.0.2.31")}
	rcode, err = ApplyGSSTSIGUpdate(ctx, svc.store, "host/dhcp01.example.test@EXAMPLE.TEST", denied, time.Now().UTC())
	if err != nil || rcode != mdns.RcodeRefused {
		t.Fatalf("out-of-grant GSS-TSIG UPDATE = rcode %d, error %v", rcode, err)
	}
	audits, err := svc.store.ListOrgAudit(ctx, org.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, audit := range audits {
		if audit.Event != store.EventDNSUpdateAttempt || audit.ActorType != model.ActorGSSTSIG || audit.ActorID != identity.ID {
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
			return
		}
	}
	t.Fatal("out-of-grant GSS-TSIG UPDATE was not audited against the identity")
}
