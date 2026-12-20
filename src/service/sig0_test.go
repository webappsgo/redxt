package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestSIG0IdentityLifecycleAndScopedUpdate(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "sig0-owner")
	org := newOrg(t, svc, owner.ID, "sig0-org")
	zoneID := newZone(t, svc, org.ID, "example.test.")
	if _, err := svc.store.DB().ExecContext(ctx,
		`UPDATE zones SET status = 'active', serial = 1, serial_policy = 'increment', verified_at = CURRENT_TIMESTAMP WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerName := "dhcp01.example.test."
	keyRR := fmt.Sprintf("%s 0 IN KEY 0 3 %d %s", signerName, mdns.ED25519, base64.StdEncoding.EncodeToString(publicKey))
	grants := []TSIGGrant{{Zone: "example.test.", Actions: []string{"update"}, Names: []string{"dhcp.example.test."}, Types: []string{"A"}}}
	identity, err := svc.CreateSIG0Identity(ctx, org.ID, owner.ID, keyRR, grants, nil)
	if err != nil {
		t.Fatalf("CreateSIG0Identity: %v", err)
	}
	if identity.ID == 0 || !identity.Enabled || identity.SignerName != signerName {
		t.Fatalf("created SIG(0) identity = %+v", identity)
	}
	if _, err := svc.CreateSIG0Identity(ctx, org.ID, owner.ID, keyRR, grants, nil); err != ErrConflict {
		t.Fatalf("duplicate SIG(0) identity create = %v, want conflict", err)
	}
	if _, err := svc.CreateSIG0Identity(ctx, org.ID, owner.ID, keyRR, []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"transfer"},
	}}, nil); err == nil {
		t.Fatal("SIG(0) identity accepted a non-update grant")
	}

	at := time.Now().UTC()
	request := signSIG0Update(t, signerName, keyRR, privateKey, "dhcp.example.test. 60 IN A 192.0.2.51", at)
	requestWire, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	rcode, err := ApplySIG0Update(ctx, svc.store, signerName, request, requestWire, at)
	if err != nil || rcode != mdns.RcodeSuccess {
		t.Fatalf("authorized SIG(0) UPDATE = rcode %d, error %v", rcode, err)
	}
	denied := signSIG0Update(t, signerName, keyRR, privateKey, "outside.example.test. 60 IN A 192.0.2.52", at)
	deniedWire, err := denied.Pack()
	if err != nil {
		t.Fatal(err)
	}
	rcode, err = ApplySIG0Update(ctx, svc.store, signerName, denied, deniedWire, at)
	if err != nil || rcode != mdns.RcodeRefused {
		t.Fatalf("out-of-grant SIG(0) UPDATE = rcode %d, error %v", rcode, err)
	}
	records, err := svc.store.ListZoneRecords(ctx, org.ID, zoneID)
	if err != nil || len(records) != 1 || records[0].RData != "192.0.2.51" {
		t.Fatalf("records after SIG(0) updates = %#v, error %v", records, err)
	}
	audits, err := svc.store.ListOrgAudit(ctx, org.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundDenied := false
	for _, audit := range audits {
		if audit.Event == "dns.update_attempt" && audit.ActorType == model.ActorSIG0 && audit.ActorID == identity.ID {
			var details struct {
				RCode  int    `json:"rcode"`
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal([]byte(audit.Details), &details); err != nil {
				t.Fatal(err)
			}
			foundDenied = foundDenied || details.RCode == mdns.RcodeRefused && details.Reason == "not_authorized"
		}
	}
	if !foundDenied {
		t.Fatal("denied SIG(0) update was not attributed to its identity")
	}
	updated, err := svc.UpdateSIG0Identity(ctx, org.ID, owner.ID, identity.ID, "", grants, false, nil)
	if err != nil || updated.Enabled {
		t.Fatalf("disable SIG(0) identity = %+v, %v", updated, err)
	}
	if _, err := svc.store.SIG0IdentityBySignerName(ctx, org.ID, signerName); err != store.ErrNotFound {
		t.Fatalf("disabled SIG(0) identity lookup = %v, want not found", err)
	}
}

func signSIG0Update(t *testing.T, signerName, keyRR string, privateKey ed25519.PrivateKey, addition string, now time.Time) *mdns.Msg {
	t.Helper()
	keyRecord, err := mdns.NewRR(keyRR)
	if err != nil {
		t.Fatal(err)
	}
	key := keyRecord.(*mdns.KEY)
	request := new(mdns.Msg)
	request.SetUpdate("example.test.")
	record, err := mdns.NewRR(addition)
	if err != nil {
		t.Fatal(err)
	}
	request.Ns = []mdns.RR{record}
	signature := &mdns.SIG{RRSIG: mdns.RRSIG{
		Hdr:       mdns.RR_Header{Name: ".", Rrtype: mdns.TypeSIG, Class: mdns.ClassANY},
		Algorithm: key.Algorithm, Inception: uint32(now.Add(-time.Minute).Unix()),
		Expiration: uint32(now.Add(time.Hour).Unix()), KeyTag: key.KeyTag(), SignerName: signerName,
	}}
	request.Extra = []mdns.RR{signature}
	prefix := make([]byte, 18)
	binary.BigEndian.PutUint16(prefix[0:2], signature.TypeCovered)
	prefix[2], prefix[3] = signature.Algorithm, signature.Labels
	binary.BigEndian.PutUint32(prefix[4:8], signature.OrigTtl)
	binary.BigEndian.PutUint32(prefix[8:12], signature.Expiration)
	binary.BigEndian.PutUint32(prefix[12:16], signature.Inception)
	binary.BigEndian.PutUint16(prefix[16:18], signature.KeyTag)
	name := make([]byte, 255)
	off, err := mdns.PackDomainName(mdns.CanonicalName(signerName), name, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := request.Copy()
	unsigned.Extra = nil
	requestWire, err := unsigned.Pack()
	if err != nil {
		t.Fatal(err)
	}
	data := append(prefix, name[:off]...)
	data = append(data, requestWire...)
	signature.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, data))
	return request
}
