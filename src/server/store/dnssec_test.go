package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestDNSSECKeyStorageAndLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dnssec-owner", "dnssec-owner@example.invalid")
	org := makeOrg(t, s, "dnssec-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "example.test.")

	keyText, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(keyText, 1)
	if err != nil {
		t.Fatal(err)
	}
	private, err := cipher.EncryptString("private-key-material")
	if err != nil {
		t.Fatal(err)
	}
	created, err := s.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zoneID, Role: "CSK", Algorithm: 15, KeyTag: 4123, Flags: 257,
		PublicKey: "public-key-material", PrivateKeyEncrypted: private,
		KeyVersion: 1, State: "published",
	}, model.AuditEntry{SubjectID: org.ID, Event: EventDNSSECKeyCreated, ActorType: model.ActorUser, ActorID: owner.ID})
	if err != nil {
		t.Fatalf("CreateDNSSECKey: %v", err)
	}
	if created.ID == 0 || created.ZoneID != zoneID || created.PublishedAt == nil {
		t.Fatalf("created key lifecycle = %+v", created)
	}
	if created.PrivateKeyEncrypted != private {
		t.Fatalf("stored private key ciphertext = %q, want retained encrypted value", created.PrivateKeyEncrypted)
	}

	listed, err := s.DNSSECKeysByZone(ctx, zoneID)
	if err != nil || len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("DNSSECKeysByZone = %+v, %v", listed, err)
	}
	encoded, err := json.Marshal(listed[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), private) || strings.Contains(string(encoded), "private_key_encrypted") {
		t.Fatalf("JSON exposed encrypted private key material: %s", encoded)
	}

	active, err := s.UpdateDNSSECKeyState(ctx, zoneID, created.ID, "active")
	if err != nil || active.State != "active" || active.ActivatedAt == nil {
		t.Fatalf("UpdateDNSSECKeyState(active) = %+v, %v", active, err)
	}
	if _, err := s.UpdateDNSSECKeyState(ctx, zoneID+1, created.ID, "retired"); err != ErrNotFound {
		t.Fatalf("wrong-zone lifecycle update error = %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateDNSSECKeyState(ctx, zoneID, created.ID, "deleted"); err == nil {
		t.Fatal("invalid DNSSEC key state was accepted")
	}
}

func TestCreateDNSSECKeyRejectsUnencryptedPrivateMaterial(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dnssec-plain", "dnssec-plain@example.invalid")
	org := makeOrg(t, s, "dnssec-plain-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "plain.test.")
	_, err := s.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zoneID, Role: "CSK", Algorithm: 15, KeyTag: 1, Flags: 257,
		PublicKey: "public-key-material", PrivateKeyEncrypted: "plain-private-key",
		KeyVersion: 1, State: "published",
	}, model.AuditEntry{SubjectID: org.ID, Event: EventDNSSECKeyCreated, ActorType: model.ActorUser, ActorID: owner.ID})
	if err == nil {
		t.Fatal("unencrypted private key material was accepted")
	}
}
