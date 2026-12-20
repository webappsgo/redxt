package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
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

	audit := model.AuditEntry{SubjectID: org.ID, Event: EventDNSSECKeyStateChanged, ActorType: model.ActorUser, ActorID: owner.ID}
	active, err := s.UpdateDNSSECKeyState(ctx, zoneID, created.ID, "active", audit)
	if err != nil || active.State != "active" || active.ActivatedAt == nil {
		t.Fatalf("UpdateDNSSECKeyState(active) = %+v, %v", active, err)
	}
	if _, err := s.UpdateDNSSECKeyState(ctx, zoneID+1, created.ID, "retired", audit); err != ErrNotFound {
		t.Fatalf("wrong-zone lifecycle update error = %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateDNSSECKeyState(ctx, zoneID, created.ID, "deleted", audit); err == nil {
		t.Fatal("invalid DNSSEC key state was accepted")
	}
	audits, err := s.ListOrgAudit(ctx, org.ID, 10, 0)
	if err != nil || len(audits) == 0 || audits[0].Event != EventDNSSECKeyStateChanged {
		t.Fatalf("key state audit = %+v, %v", audits, err)
	}
}

func TestAdvanceDNSSECZSKRolloversWaitsForCacheWindows(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "zsk-owner", "zsk-owner@example.invalid")
	org := makeOrg(t, s, "zsk-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "zsk.example.test.")
	if _, err := s.DB().ExecContext(ctx, `UPDATE zones SET status = 'active', verified_at = CURRENT_TIMESTAMP,
		dnssec_enabled = 1, default_ttl = 60, soa_ttl = 60 WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO records (zone_id, name, type, class, ttl, rdata)
		VALUES (?, 'www.zsk.example.test.', 'A', 'IN', 120, '192.0.2.10')`, zoneID); err != nil {
		t.Fatal(err)
	}
	keyText, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(keyText, 1)
	if err != nil {
		t.Fatal(err)
	}
	private, err := cipher.EncryptString("encrypted-test-key")
	if err != nil {
		t.Fatal(err)
	}
	audit := model.AuditEntry{SubjectID: org.ID, Event: EventDNSSECKeyCreated, ActorType: model.ActorUser, ActorID: owner.ID}
	oldKey, err := s.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zoneID, Role: "zsk", Algorithm: 13, Flags: 256, PublicKey: "old-public",
		PrivateKeyEncrypted: private, KeyVersion: 1, State: "active",
	}, audit)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := s.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zoneID, PreviousKeyID: oldKey.ID, Role: "zsk", Algorithm: 13, Flags: 256,
		PublicKey: "new-public", PrivateKeyEncrypted: private, KeyVersion: 1, State: "published",
	}, audit)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Second)
	if _, err := s.DB().ExecContext(ctx, `UPDATE dnssec_keys SET published_at = ? WHERE id = ?`, database.FormatTime(base), newKey.ID); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.AdvanceDNSSECZSKRollovers(ctx, base.Add(119*time.Second)); err != nil || changed != 0 {
		t.Fatalf("rollover before max RR TTL = %d, %v; want no transition", changed, err)
	}
	if changed, err := s.AdvanceDNSSECZSKRollovers(ctx, base.Add(120*time.Second)); err != nil || changed != 2 {
		t.Fatalf("rollover after DNSKEY publication window = %d, %v; want replacement activation and predecessor retirement", changed, err)
	}
	active, err := s.DNSSECKeyByID(ctx, zoneID, newKey.ID)
	if err != nil || active.State != "active" || active.ActivatedAt == nil || active.PreviousKeyID != oldKey.ID {
		t.Fatalf("replacement lifecycle = %+v, %v", active, err)
	}
	retired, err := s.DNSSECKeyByID(ctx, zoneID, oldKey.ID)
	if err != nil || retired.State != "retired" || retired.RetiredAt == nil || !retired.RetiredAt.Equal(*active.ActivatedAt) {
		t.Fatalf("previous key lifecycle = %+v, %v", retired, err)
	}
	graceEnd := retired.RetiredAt.Add(24*time.Hour + 120*time.Second)
	if changed, err := s.AdvanceDNSSECZSKRollovers(ctx, graceEnd); err != nil || changed != 0 {
		t.Fatalf("rollover after DNSKEY publication grace = %d, %v; want no repeated transition", changed, err)
	}
}

func TestDNSSECParentCheckAlertsOnMismatchTransitions(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dnssec-monitor", "dnssec-monitor@example.invalid")
	org := makeOrg(t, s, "dnssec-monitor-org", owner.ID)
	checkedAt := now().UTC()

	alert, err := s.RecordDNSSECParentCheck(ctx, org.ID, "Example.Test.", true, checkedAt)
	if err != nil || alert {
		t.Fatalf("initial matching result = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECParentCheck(ctx, org.ID, "example.test", false, checkedAt.Add(time.Minute))
	if err != nil || !alert {
		t.Fatalf("first mismatch result = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECParentCheck(ctx, org.ID, "example.test", false, checkedAt.Add(2*time.Minute))
	if err != nil || alert {
		t.Fatalf("repeated mismatch result = alert %t, err %v", alert, err)
	}
	if err := s.RecordDNSSECParentCheckFailure(ctx, org.ID, "example.test", "resolver timeout", checkedAt.Add(3*time.Minute)); err != nil {
		t.Fatalf("RecordDNSSECParentCheckFailure: %v", err)
	}
	alert, err = s.RecordDNSSECParentCheck(ctx, org.ID, "example.test", false, checkedAt.Add(4*time.Minute))
	if err != nil || alert {
		t.Fatalf("mismatch after lookup failure = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECParentCheck(ctx, org.ID, "example.test", true, checkedAt.Add(5*time.Minute))
	if err != nil || alert {
		t.Fatalf("recovery result = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECParentCheck(ctx, org.ID, "example.test", false, checkedAt.Add(6*time.Minute))
	if err != nil || !alert {
		t.Fatalf("mismatch after recovery = alert %t, err %v", alert, err)
	}
}

func TestAdvanceDNSSECKSKRolloversWaitsForParentDSChanges(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "ksk-rollover", "ksk-rollover@example.invalid")
	org := makeOrg(t, s, "ksk-rollover-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "ksk-rollover.example.test.")
	if _, err := s.DB().ExecContext(ctx, `UPDATE zones SET status = 'active', verified_at = CURRENT_TIMESTAMP,
		dnssec_enabled = 1 WHERE id = ?`, zoneID); err != nil {
		t.Fatal(err)
	}
	keyText, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(keyText, 1)
	if err != nil {
		t.Fatal(err)
	}
	private, err := cipher.EncryptString("encrypted-ksk-material")
	if err != nil {
		t.Fatal(err)
	}
	audit := model.AuditEntry{SubjectID: org.ID, Event: EventDNSSECKeyCreated, ActorType: model.ActorUser, ActorID: owner.ID}
	previous, err := s.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zoneID, Role: "ksk", Algorithm: 15, KeyTag: 101, Flags: 257,
		PublicKey: "AQID", PrivateKeyEncrypted: private, KeyVersion: 1, State: "active",
	}, audit)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := s.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zoneID, PreviousKeyID: previous.ID, Role: "ksk", Algorithm: 15, KeyTag: 202, Flags: 257,
		PublicKey: "BAUG", PrivateKeyEncrypted: private, KeyVersion: 1, State: "published",
	}, audit)
	if err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Now().UTC().Truncate(time.Second)
	if changed, err := s.AdvanceDNSSECKSKRollovers(ctx, zoneID, map[int64]bool{previous.ID: true}, checkedAt); err != nil || changed != 0 {
		t.Fatalf("old-only parent DS transition = %d, %v; want no change", changed, err)
	}
	if changed, err := s.AdvanceDNSSECKSKRollovers(ctx, zoneID, map[int64]bool{previous.ID: true, replacement.ID: true}, checkedAt); err != nil || changed != 1 {
		t.Fatalf("overlapping parent DS transition = %d, %v; want replacement activation only", changed, err)
	}
	activeReplacement, err := s.DNSSECKeyByID(ctx, zoneID, replacement.ID)
	if err != nil || activeReplacement.State != "active" || activeReplacement.ActivatedAt == nil {
		t.Fatalf("replacement after parent publishes its DS = %+v, %v", activeReplacement, err)
	}
	activePrevious, err := s.DNSSECKeyByID(ctx, zoneID, previous.ID)
	if err != nil || activePrevious.State != "active" {
		t.Fatalf("predecessor while parent still publishes its DS = %+v, %v", activePrevious, err)
	}
	if changed, err := s.AdvanceDNSSECKSKRollovers(ctx, zoneID, map[int64]bool{replacement.ID: true}, checkedAt.Add(time.Minute)); err != nil || changed != 1 {
		t.Fatalf("replacement-only parent DS transition = %d, %v; want predecessor retirement", changed, err)
	}
	retiredPrevious, err := s.DNSSECKeyByID(ctx, zoneID, previous.ID)
	if err != nil || retiredPrevious.State != "retired" || retiredPrevious.RetiredAt == nil {
		t.Fatalf("predecessor after parent removes its DS = %+v, %v", retiredPrevious, err)
	}
	if changed, err := s.AdvanceDNSSECKSKRollovers(ctx, zoneID, map[int64]bool{replacement.ID: true}, checkedAt.Add(2*time.Minute)); err != nil || changed != 0 {
		t.Fatalf("repeated parent DS check = %d, %v; want no repeated transition", changed, err)
	}
	var systemTransitions int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM organization_audit
		WHERE org_id = ? AND event = ? AND actor_type = ? AND details LIKE '%parent_ds%'`,
		org.ID, EventDNSSECKeyStateChanged, model.ActorSystem).Scan(&systemTransitions); err != nil || systemTransitions != 2 {
		t.Fatalf("parent-coordinated system audit transitions = %d, %v; want two", systemTransitions, err)
	}
}

func TestDNSSECSignatureExpiryAlertsOnWindowTransition(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dnssec-expiry", "dnssec-expiry@example.invalid")
	org := makeOrg(t, s, "dnssec-expiry-org", owner.ID)
	checkedAt := now().UTC()
	window := 6 * time.Hour

	alert, err := s.RecordDNSSECSignatureExpiry(ctx, org.ID, "example.test.", checkedAt.Add(24*time.Hour), checkedAt, window)
	if err != nil || alert {
		t.Fatalf("initial distant expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECSignatureExpiry(ctx, org.ID, "example.test", checkedAt.Add(5*time.Hour), checkedAt.Add(time.Hour), window)
	if err != nil || !alert {
		t.Fatalf("first near expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECSignatureExpiry(ctx, org.ID, "example.test", checkedAt.Add(5*time.Hour), checkedAt.Add(2*time.Hour), window)
	if err != nil || alert {
		t.Fatalf("repeated near expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECSignatureExpiry(ctx, org.ID, "example.test", checkedAt.Add(48*time.Hour), checkedAt.Add(3*time.Hour), window)
	if err != nil || alert {
		t.Fatalf("renewed distant expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECSignatureExpiry(ctx, org.ID, "example.test", checkedAt.Add(8*time.Hour), checkedAt.Add(45*time.Hour), window)
	if err != nil || !alert {
		t.Fatalf("new near expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordDNSSECSignatureExpiry(ctx, org.ID, "example.test", checkedAt.Add(8*time.Hour), checkedAt.Add(46*time.Hour), window)
	if err != nil || alert {
		t.Fatalf("repeated expired signature = alert %t, err %v", alert, err)
	}
}

func TestRDAPExpiryAlertsOncePerDateAndTracksLookupGaps(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "rdap-monitor", "rdap-monitor@example.invalid")
	org := makeOrg(t, s, "rdap-monitor-org", owner.ID)
	checkedAt := now().UTC()
	window := 30 * 24 * time.Hour
	expiresAt := checkedAt.Add(90 * 24 * time.Hour)

	alert, err := s.RecordRDAPExpiry(ctx, org.ID, "Example.COM.", expiresAt, checkedAt, window)
	if err != nil || alert {
		t.Fatalf("initial distant expiry = alert %t, err %v", alert, err)
	}
	due, err := s.RDAPCheckDue(ctx, org.ID, "example.com", checkedAt.Add(23*time.Hour), 24*time.Hour)
	if err != nil || due {
		t.Fatalf("RDAP check at 23h = due %t, err %v", due, err)
	}
	due, err = s.RDAPCheckDue(ctx, org.ID, "example.com", checkedAt.Add(24*time.Hour), 24*time.Hour)
	if err != nil || !due {
		t.Fatalf("RDAP check at 24h = due %t, err %v", due, err)
	}
	nearExpiry := checkedAt.Add(20 * 24 * time.Hour)
	alert, err = s.RecordRDAPExpiry(ctx, org.ID, "example.com", nearExpiry, checkedAt.Add(time.Hour), window)
	if err != nil || !alert {
		t.Fatalf("first near expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordRDAPExpiry(ctx, org.ID, "example.com", nearExpiry, checkedAt.Add(2*time.Hour), window)
	if err != nil || alert {
		t.Fatalf("repeated expiry = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordRDAPFailure(ctx, org.ID, "example.com", "registry unavailable", checkedAt.Add(3*time.Hour))
	if err != nil || !alert {
		t.Fatalf("first lookup gap = alert %t, err %v", alert, err)
	}
	due, err = s.RDAPCheckDue(ctx, org.ID, "example.com", checkedAt.Add(3*time.Hour+time.Minute), 24*time.Hour)
	if err != nil || !due {
		t.Fatalf("failed RDAP lookup retry = due %t, err %v", due, err)
	}
	alert, err = s.RecordRDAPFailure(ctx, org.ID, "example.com", "registry unavailable", checkedAt.Add(4*time.Hour))
	if err != nil || alert {
		t.Fatalf("repeated lookup gap = alert %t, err %v", alert, err)
	}
	alert, err = s.RecordRDAPExpiry(ctx, org.ID, "example.com", expiresAt, checkedAt.Add(5*time.Hour), window)
	if err != nil || alert {
		t.Fatalf("registry recovery = alert %t, err %v", alert, err)
	}
	var storedExpiry, rdapError string
	if err := s.db.QueryRowContext(ctx,
		`SELECT rdap_expires_at, rdap_last_error FROM domain_monitors WHERE org_id = ? AND domain = ?`, org.ID, "example.com",
	).Scan(&storedExpiry, &rdapError); err != nil {
		t.Fatal(err)
	}
	if storedExpiry == "" || rdapError != "" {
		t.Fatalf("RDAP recovery state expiry=%q error=%q", storedExpiry, rdapError)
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
