package overlay

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cretz/bine/torutil"
	"github.com/cretz/bine/torutil/ed25519"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

func TestValidateTorKeyFilesDerivesAndChecksHostnameAndPublicKey(t *testing.T) {
	key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	secret := torKeyFile(torSecretKeyHeader, key.PrivateKey())
	public := torKeyFile(torPublicKeyHeader, key.PublicKey())
	address := torutil.OnionServiceIDFromV3PublicKey(key.PublicKey()) + ".onion"
	got, err := ValidateTorKeyFiles(secret, public, []byte(address+"\n"))
	if err != nil || got != address {
		t.Fatalf("ValidateTorKeyFiles = %q, %v; want %q", got, err, address)
	}
	badPublic := append([]byte(nil), public...)
	badPublic[len(badPublic)-1] ^= 1
	if _, err := ValidateTorKeyFiles(secret, badPublic, []byte(address)); err == nil {
		t.Fatal("mismatched public key was accepted")
	}
	if _, err := ValidateTorKeyFiles(secret, public, []byte("different.onion")); err == nil {
		t.Fatal("mismatched hostname was accepted")
	}
}

func TestTorVanityPrefixRequiresLowercaseBase32(t *testing.T) {
	manager := NewTorManager(context.Background(), &config.Tor{Enabled: true}, paths.Paths{Data: t.TempDir()}, nil)
	for _, prefix := range []string{"", "A", "a0", "a1", "a8", "a9", "abcdefg"} {
		if err := manager.StartVanity(prefix, 1); err == nil {
			t.Errorf("StartVanity(%q) succeeded for an invalid prefix", prefix)
		}
	}
}

func TestSaveTorVanityCandidateUsesPrivateFilesAndValidHostname(t *testing.T) {
	key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	address := torutil.OnionServiceIDFromV3PublicKey(key.PublicKey()) + ".onion"
	manager := NewTorManager(t.Context(), nil, paths.Paths{Data: t.TempDir()}, nil)
	if err := manager.saveVanityCandidate(address, key); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(manager.paths.Data, "tor", torVanityDirName, address)
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		info, err := os.Stat(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	status := manager.VanityStatus()
	if len(status.Candidates) != 1 || status.Candidates[0] != address {
		t.Fatalf("VanityStatus candidates = %v, want [%s]", status.Candidates, address)
	}
}
