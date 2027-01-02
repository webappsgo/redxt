package startup

import (
	"sort"

	"github.com/webappsgo/redxt/src/config"
)

func applyImportedDNSCredentials(cfg *config.Config, imported config.DNSCredentialFile, source string) []string {
	credentials := cfg.SSL.LetsEncrypt.DNS.Credentials
	if credentials == nil {
		credentials = make(map[string]string)
		cfg.SSL.LetsEncrypt.DNS.Credentials = credentials
	}
	updated := make([]string, 0, 4)
	set := func(key, value string) {
		if value != "" && credentials[key] != value {
			credentials[key] = value
			updated = append(updated, "ssl.letsencrypt.dns.credentials."+key)
		}
	}
	set("DNSUPDATE_TSIG_KEY", imported.Name)
	set("DNSUPDATE_TSIG_SECRET", imported.Secret)
	set("DNSUPDATE_TSIG_ALGORITHM", imported.Algorithm)
	if credentials["DNSUPDATE_NAMESERVER"] == "" && imported.Nameserver != "" {
		set("DNSUPDATE_NAMESERVER", imported.Nameserver)
	}
	if len(updated) == 0 {
		return nil
	}
	sort.Strings(updated)
	for _, key := range updated {
		cfg.SetSource(key, source)
	}
	return updated
}
