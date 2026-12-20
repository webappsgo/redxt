package store

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

func TestTSIGKeyByNameRequiresOneActiveGlobalIdentity(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ownerA := makeUser(t, s, "tsigowner", "tsigowner@example.test")
	orgA := makeOrg(t, s, "tsigowner", ownerA.ID)
	insertTSIGLookupKey(t, s, orgA.ID, "update.example.test.", "[]", 0, nil)
	key, err := s.TSIGKeyByName(ctx, "UPDATE.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if key.OrgID != orgA.ID || key.Name != "update.example.test." || key.SecretEncrypted != "v1:encrypted" {
		t.Fatalf("looked up key metadata = %#v", key)
	}
	if _, err := s.TSIGKeyByName(ctx, "missing.example.test."); err != ErrNotFound {
		t.Fatalf("missing key error = %v, want ErrNotFound", err)
	}

	ownerB := makeUser(t, s, "tsigowner2", "tsigowner2@example.test")
	orgB := makeOrg(t, s, "tsigowner2", ownerB.ID)
	insertTSIGLookupKey(t, s, orgB.ID, "update.example.test", "[]", 0, nil)
	if _, err := s.TSIGKeyByName(ctx, "update.example.test."); err == nil {
		t.Fatal("ambiguous cross-organization key name was resolved")
	}
}

func TestTSIGKeyByNameRejectsDeprecatedAndExpiredKeys(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "tsiginactive", "tsiginactive@example.test")
	org := makeOrg(t, s, "tsiginactive", owner.ID)
	insertTSIGLookupKey(t, s, org.ID, "expired.example.test.", "[]", 0, timePointer(now().Add(-time.Minute)))
	insertTSIGLookupKey(t, s, org.ID, "deprecated.example.test.", "[]", 1, nil)
	for _, name := range []string{"expired.example.test.", "deprecated.example.test."} {
		if _, err := s.TSIGKeyByName(ctx, name); err != ErrNotFound {
			t.Errorf("TSIGKeyByName(%q) error = %v, want ErrNotFound", name, err)
		}
	}
}

func TestTSIGKeyByNameResolvesDeprecatedLegacyHMACMD5(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "tsiglegacy", "tsiglegacy@example.test")
	org := makeOrg(t, s, "tsiglegacy", owner.ID)
	_, err := s.DB().ExecContext(ctx,
		`INSERT INTO tsig_keys (org_id, name, algorithm, secret_encrypted, key_version, grants, deprecated, created_at)
		 VALUES (?, ?, 'hmac-md5', 'v1:encrypted', 1, '[]', 1, ?)`,
		org.ID, "legacy.example.test.", database.FormatTime(now()))
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.TSIGKeyByName(ctx, "legacy.example.test.")
	if err != nil {
		t.Fatalf("TSIGKeyByName for imported legacy key: %v", err)
	}
	if key.Algorithm != "hmac-md5" || !key.Deprecated {
		t.Fatalf("resolved legacy key = %+v", key)
	}
}

func insertTSIGLookupKey(t *testing.T, s *Store, orgID int64, name, grants string, deprecated int, expiresAt *time.Time) {
	t.Helper()
	var expires any
	if expiresAt != nil {
		expires = database.FormatTime(*expiresAt)
	}
	_, err := s.DB().ExecContext(context.Background(),
		`INSERT INTO tsig_keys (org_id, name, algorithm, secret_encrypted, key_version, grants, deprecated, expires_at, created_at)
		 VALUES (?, ?, 'hmac-sha256', 'v1:encrypted', 1, ?, ?, ?, ?)`,
		orgID, name, grants, deprecated, expires, database.FormatTime(now()))
	if err != nil {
		t.Fatal(err)
	}
}
