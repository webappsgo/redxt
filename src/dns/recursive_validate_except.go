package dns

import (
	"strings"

	mdns "github.com/miekg/dns"
)

var recursiveDNSSECValidateExcept = []string{"onion.", "exit."}

func recursiveDNSSECValidationExcept(name string) bool {
	canonical := strings.ToLower(mdns.CanonicalName(strings.TrimSpace(name)))
	if canonical == "" {
		return false
	}
	for _, zone := range recursiveDNSSECValidateExcept {
		if canonical == zone || mdns.IsSubDomain(zone, canonical) {
			return true
		}
	}
	return false
}
