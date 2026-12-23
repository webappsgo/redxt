package startup

import (
	"reflect"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestApplyImportedDNSCredentialsPreservesExplicitNameserver(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"DNSUPDATE_NAMESERVER": "explicit.example.test:5353"}
	changed := applyImportedDNSCredentials(cfg, config.DNSCredentialFile{
		Name: "acme.example.test.", Secret: "c2VjcmV0", Algorithm: "hmac-sha512.", Nameserver: "file.example.test:53",
	}, "/etc/certbot/dns.conf")
	want := []string{
		"server.ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_ALGORITHM",
		"server.ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_KEY",
		"server.ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_SECRET",
	}
	if !reflect.DeepEqual(changed, want) {
		t.Fatalf("changed keys = %v, want %v", changed, want)
	}
	if got := cfg.Server.SSL.LetsEncrypt.DNSCredentials["DNSUPDATE_NAMESERVER"]; got != "explicit.example.test:5353" {
		t.Fatalf("explicit nameserver replaced by %q", got)
	}
	if got := cfg.Source("server.ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_SECRET"); got != "/etc/certbot/dns.conf" {
		t.Fatalf("secret source = %q", got)
	}
	if got := applyImportedDNSCredentials(cfg, config.DNSCredentialFile{
		Name: "acme.example.test.", Secret: "c2VjcmV0", Algorithm: "hmac-sha512.", Nameserver: "file.example.test:53",
	}, "/etc/certbot/dns.conf"); len(got) != 0 {
		t.Fatalf("unchanged import reported changes: %v", got)
	}
}
