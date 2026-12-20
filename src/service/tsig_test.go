package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/user"
)

func TestTSIGKeyLifecycleAndSecretDisclosure(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "tsig-owner")
	org := newOrg(t, svc, owner.ID, "tsig-org")
	grants := []TSIGGrant{{Zone: "example.test.", Actions: []string{"update"}, Names: []string{"_acme-challenge.example.test."}, Types: []string{"TXT"}}}
	created, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "acme", "", grants, true, nil)
	if err != nil {
		t.Fatalf("CreateTSIGKey: %v", err)
	}
	if created.Key.ID == 0 || created.Key.Algorithm != "hmac-sha512" || created.Secret == "" {
		t.Fatalf("created result = %+v", created)
	}
	decoded, err := json.Marshal(created.Key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(decoded), "secret") || strings.Contains(string(decoded), "encrypted") {
		t.Fatalf("key metadata exposed secret material: %s", decoded)
	}
	read, err := svc.TSIGKey(ctx, org.ID, owner.ID, created.Key.ID)
	if err != nil {
		t.Fatalf("TSIGKey: %v", err)
	}
	if _, err := svc.TSIGKey(ctx, org.ID+1, owner.ID, created.Key.ID); err != ErrNotFound {
		t.Fatalf("cross-org read = %v, want not found", err)
	}
	if _, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "bad", "hmac-sha256", []TSIGGrant{{Zone: "example.test.", Actions: []string{"update"}, Names: []string{"www.example.test."}}}, true, nil); err == nil {
		t.Fatal("ACME-only key accepted a non-ACME name")
	}
	if _, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "outside", "hmac-sha256", []TSIGGrant{{Zone: "example.test.", Actions: []string{"update"}, Names: []string{"_acme-challenge.other.test."}}}, true, nil); err == nil {
		t.Fatal("ACME-only key accepted a challenge name outside its granted zone")
	}
	if _, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "legacy", "hmac-md5", nil, false, nil); err == nil {
		t.Fatal("new TSIG key generation accepted legacy HMAC-MD5")
	}
	member := newUser(t, svc, "tsig-viewer")
	addMember(t, svc, org, owner.ID, member, user.RoleViewer)
	if _, err := svc.TSIGKeys(ctx, org.ID, member.ID); err != nil {
		t.Fatalf("member metadata read: %v", err)
	}
	if _, err := svc.CreateTSIGKey(ctx, org.ID, member.ID, "denied", "hmac-sha256", grants, false, nil); err != ErrForbidden {
		t.Fatalf("viewer create = %v, want forbidden", err)
	}
	updated, err := svc.UpdateTSIGKey(ctx, org.ID, owner.ID, read.ID, grants, true, nil)
	if err != nil || !updated.Deprecated {
		t.Fatalf("UpdateTSIGKey = %+v, %v", updated, err)
	}
	if err := svc.RevokeTSIGKey(ctx, org.ID, owner.ID, read.ID); err != nil {
		t.Fatalf("RevokeTSIGKey: %v", err)
	}
	if _, err := svc.TSIGKey(ctx, org.ID, owner.ID, read.ID); err != ErrNotFound {
		t.Fatalf("revoked read = %v, want not found", err)
	}
}

func TestImportTSIGKeyEncryptsSecretAndMarksLegacyAlgorithmDeprecated(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "tsig-import-owner")
	org := newOrg(t, svc, owner.ID, "tsig-import-org")
	secret := base64.StdEncoding.EncodeToString([]byte("existing BIND shared secret"))

	key, err := svc.ImportTSIGKey(ctx, org.ID, owner.ID, "primary.example.test.", "hmac-sha256.", secret, nil)
	if err != nil {
		t.Fatalf("ImportTSIGKey: %v", err)
	}
	if key.ID < 1 || key.Algorithm != "hmac-sha256" || key.Deprecated || key.SecretEncrypted != "" {
		t.Fatalf("imported modern key = %+v", key)
	}
	stored, err := svc.store.TSIGKeyByName(ctx, key.Name)
	if err != nil {
		t.Fatalf("read encrypted imported key: %v", err)
	}
	decrypted, err := svc.cipher.DecryptString(stored.SecretEncrypted)
	if err != nil || decrypted != secret {
		t.Fatalf("decrypt imported TSIG secret = %q, %v", decrypted, err)
	}
	encoded, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), "encrypted") {
		t.Fatalf("imported key metadata exposed secret material: %s", encoded)
	}

	legacy, err := svc.ImportTSIGKey(ctx, org.ID, owner.ID, "legacy.example.test.", "hmac-md5.sig-alg.reg.int.", secret, nil)
	if err != nil {
		t.Fatalf("ImportTSIGKey legacy HMAC-MD5: %v", err)
	}
	if legacy.Algorithm != "hmac-md5" || !legacy.Deprecated {
		t.Fatalf("legacy imported key = %+v, want canonical and deprecated", legacy)
	}
}

func TestImportTSIGKeyRejectsInvalidCredentialsAndUnauthorizedActors(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "tsig-import-denied-owner")
	org := newOrg(t, svc, owner.ID, "tsig-import-denied-org")
	member := newUser(t, svc, "tsig-import-denied-member")
	addMember(t, svc, org, owner.ID, member, user.RoleViewer)
	secret := base64.StdEncoding.EncodeToString([]byte("existing secret"))
	if _, err := svc.ImportTSIGKey(ctx, org.ID, member.ID, "denied", "hmac-sha256", secret, nil); err != ErrForbidden {
		t.Fatalf("viewer import = %v, want forbidden", err)
	}
	for _, test := range []struct {
		algorithm string
		secret    string
	}{
		{algorithm: "hmac-sha999", secret: secret},
		{algorithm: "hmac-sha256", secret: "not-base64"},
		{algorithm: "hmac-sha256", secret: ""},
	} {
		if _, err := svc.ImportTSIGKey(ctx, org.ID, owner.ID, "invalid", test.algorithm, test.secret, nil); err == nil {
			t.Errorf("ImportTSIGKey(%q, %q) succeeded for invalid input", test.algorithm, test.secret)
		}
	}
}
