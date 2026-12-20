package dns

import (
	"strings"

	mdns "github.com/miekg/dns"
)

func dnssecDelegationRecords(keys []SigningKey, zone Zone, qtype uint16) []mdns.RR {
	records := make([]mdns.RR, 0, len(keys))
	for _, key := range keys {
		if key.Public == nil || (!strings.EqualFold(key.Role, "ksk") && !strings.EqualFold(key.Role, "csk")) {
			continue
		}
		public := mdns.Copy(key.Public).(*mdns.DNSKEY)
		public.Hdr.Name = zone.Name
		public.Hdr.Class = mdns.ClassINET
		public.Hdr.Ttl = zone.DefaultTTL
		switch qtype {
		case mdns.TypeCDNSKEY:
			records = append(records, public.ToCDNSKEY())
		case mdns.TypeCDS:
			if ds := public.ToDS(mdns.SHA256); ds != nil {
				records = append(records, ds.ToCDS())
			}
		}
	}
	return records
}
