package service

import (
	"context"
	"testing"
	"time"
)

func TestAuthorizeTSIGSecondaryNotifyRequiresExactVerifiedSecondary(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "secondary-notify")
	org := newOrg(t, svc, owner.ID, "secondary-notify-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{
		Name: "secondary.example.test", Kind: "secondary", Primaries: []string{"192.0.2.53"},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err := svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	_, err = svc.CreateTSIGKey(ctx, org.ID, owner.ID, "secondary-xfr.example.test", "hmac-sha256",
		[]TSIGGrant{{Zone: zone.Name, Actions: []string{"transfer"}}}, false, nil)
	if err != nil {
		t.Fatalf("CreateTSIGKey: %v", err)
	}
	keyName := "secondary-xfr.example.test."
	verified, allowed, err := AuthorizeTSIGSecondaryNotify(ctx, svc.store, keyName, zone.Name, time.Now().UTC())
	if err != nil || !allowed || verified.ID != zone.ID {
		t.Fatalf("verified secondary NOTIFY = zone %#v allowed=%t err=%v", verified, allowed, err)
	}
	if _, allowed, err := AuthorizeTSIGSecondaryNotify(ctx, svc.store, keyName, "other.example.test.", time.Now().UTC()); err != nil || allowed {
		t.Fatalf("wrong-zone NOTIFY allowed=%t err=%v", allowed, err)
	}
}
