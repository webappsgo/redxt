package externalauth

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"
)

func TestNewLDAPClientRequiresSecureNonLoopbackTransport(t *testing.T) {
	provider := map[string]any{"name": "corp", "server": "ldap://directory.example.test:389", "base_dn": "dc=example,dc=test", "user_filter": "(uid={username})", "tls_mode": "none"}
	if _, err := NewLDAPClient(provider); err == nil {
		t.Fatal("NewLDAPClient accepted plaintext on a non-loopback host")
	}
	provider["tls_mode"] = "starttls"
	if _, err := NewLDAPClient(provider); err != nil {
		t.Fatalf("NewLDAPClient rejected secure StartTLS config: %v", err)
	}
}

func TestLDAPIdentityFailureThrottleIsBoundedAndExpires(t *testing.T) {
	client := &LDAPClient{identityFailures: make(map[[32]byte]ldapFailureWindow)}
	identity := sha256.Sum256([]byte("person"))
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for range ldapIdentityFailureLimit {
		client.recordIdentityFailure(identity, now)
	}
	if !client.identityBlocked(identity, now) {
		t.Fatal("identity throttle did not block after the configured failure bound")
	}
	if client.identityBlocked(identity, now.Add(ldapIdentityFailureBackoff)) {
		t.Fatal("identity throttle remained blocked after its backoff expired")
	}
}

func TestLDAPObjectGUIDUsesCanonicalUUIDByteOrder(t *testing.T) {
	got := canonicalObjectGUID([]byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	if got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("canonicalObjectGUID() = %q", got)
	}
	if got := canonicalObjectGUID([]byte{1, 2}); got != "" {
		t.Fatalf("canonicalObjectGUID(short) = %q, want empty", got)
	}
}

func TestLDAPClientRejectsEmptyCredentialsWithoutNetworkAccess(t *testing.T) {
	client, err := NewLDAPClient(map[string]any{"name": "local", "server": "ldap://localhost:389", "base_dn": "dc=example,dc=test", "user_filter": "(uid={username})", "tls_mode": "none"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Authenticate(context.Background(), "", "secret"); err == nil {
		t.Fatal("Authenticate accepted empty username")
	}
}
