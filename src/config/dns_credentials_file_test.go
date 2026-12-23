package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadDNSCredentialFileImportsBINDKeyWithoutWritingFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "ssl"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ssl", "named.key")
	contents := `key "acme.example." { algorithm hmac-sha512.; secret "c2VjcmV0"; };`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDNSCredentialFile(dir, "named.key")
	if err != nil {
		t.Fatalf("ReadDNSCredentialFile: %v", err)
	}
	if got.Name != "acme.example." || got.Secret != "c2VjcmV0" || got.Algorithm != "hmac-sha512." || got.Nameserver != "" || got.WarnMode {
		t.Fatalf("imported key = %+v", got)
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || string(unchanged) != contents {
		t.Fatalf("key file changed: %q, err=%v", unchanged, err)
	}
}

func TestReadDNSCredentialFileImportsCertbotCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.conf")
	contents := "# certbot credentials\ndns_rfc2136_server = ns1.example.test\ndns_rfc2136_port = 5353\ndns_rfc2136_name = acme.example.test.\ndns_rfc2136_secret = c2VjcmV0\ndns_rfc2136_algorithm = HMAC-SHA512\ndns_rfc2136_sign_query = true\nignored = value\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDNSCredentialFile(t.TempDir(), path)
	if err != nil {
		t.Fatalf("ReadDNSCredentialFile: %v", err)
	}
	if got.Name != "acme.example.test." || got.Secret != "c2VjcmV0" || got.Algorithm != "hmac-sha512." || got.Nameserver != "ns1.example.test:5353" {
		t.Fatalf("imported credentials = %+v", got)
	}
}

func TestReadDNSCredentialFileRejectsSymlinkAndUnsupportedAlgorithm(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(`key "acme." { algorithm hmac-sha256.; secret "c2VjcmV0"; };`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(key, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ReadDNSCredentialFile(dir, link); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlink error = %v", err)
	}
	for _, contents := range []string{
		`key "acme." { algorithm hmac-md5.sig-alg.reg.int.; secret "c2VjcmV0"; };`,
		"dns_rfc2136_server = ns1.example.test\ndns_rfc2136_name = acme.\ndns_rfc2136_secret = c2VjcmV0\n",
		"dns_rfc2136_server = ns1.example.test:service\ndns_rfc2136_name = acme.\ndns_rfc2136_secret = c2VjcmV0\ndns_rfc2136_algorithm = HMAC-SHA256\n",
		"dns_rfc2136_server = invalid host!\ndns_rfc2136_name = acme.\ndns_rfc2136_secret = c2VjcmV0\ndns_rfc2136_algorithm = HMAC-SHA256\n",
	} {
		if _, err := parseDNSCredentialFile(contents); err == nil {
			t.Fatalf("accepted invalid key file %q", contents)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "ssl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDNSCredentialFile(dir, "../key"); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("relative path escape error = %v", err)
	}
}

func TestReadDNSCredentialFileWarnsForReadableMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(`key "acme." { algorithm hmac-sha256.; secret "c2VjcmV0"; };`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDNSCredentialFile(t.TempDir(), path)
	if err != nil {
		t.Fatalf("ReadDNSCredentialFile: %v", err)
	}
	if !got.WarnMode {
		t.Fatal("readable credential mode did not request a warning")
	}
}
