package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	maxSecondaryTransferRecords = 100000
	maxSecondaryTransferBytes   = 64 << 20
)

// SecondarySnapshot is a complete validated snapshot ready for atomic storage.
type SecondarySnapshot struct {
	Zone     Zone
	Records  []mdns.RR
	NoChange bool
}

// FetchSecondarySnapshot requests IXFR from configured masters and falls back
// to AXFR when the master cannot provide a usable incremental response.
func FetchSecondarySnapshot(ctx context.Context, zone Zone, primaries []string, current []mdns.RR, keyName, algorithm, secret string) (SecondarySnapshot, error) {
	if zone.Kind != "secondary" || len(primaries) == 0 {
		return SecondarySnapshot{}, errors.New("dns: an active secondary zone and configured masters are required")
	}
	keyName = mdns.CanonicalName(strings.TrimSpace(keyName))
	if keyName == "." || secret == "" || algorithm == "" {
		return SecondarySnapshot{}, errors.New("dns: an active TSIG credential is required for secondary transfer")
	}
	var failures []string
	for _, primary := range primaries {
		endpoint, err := canonicalTransferEndpoint(primary)
		if err != nil {
			failures = append(failures, "invalid configured master endpoint")
			continue
		}
		if zone.SerialKnown {
			response, transferErr := fetchTransfer(ctx, zone, endpoint, keyName, algorithm, secret, true)
			if transferErr == nil {
				if snapshot, parseErr := applySecondaryTransfer(zone, current, response); parseErr == nil {
					return snapshot, nil
				}
			}
			failures = append(failures, "IXFR unavailable or invalid")
		}
		response, transferErr := fetchTransfer(ctx, zone, endpoint, keyName, algorithm, secret, false)
		if transferErr == nil {
			if snapshot, parseErr := applySecondaryTransfer(zone, nil, response); parseErr == nil {
				return snapshot, nil
			}
		}
		failures = append(failures, "AXFR unavailable or invalid")
	}
	return SecondarySnapshot{}, fmt.Errorf("dns: secondary transfer failed for all configured masters: %s", strings.Join(failures, "; "))
}

func canonicalTransferEndpoint(endpoint string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return "", err
	}
	if host == "" || port == "" {
		return "", errors.New("dns: transfer endpoint requires a host and port")
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.ToLower(host), "."), port), nil
}

func fetchTransfer(ctx context.Context, zone Zone, endpoint, keyName, algorithm, secret string, ixfr bool) ([]mdns.RR, error) {
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	defer func() { _ = connection.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	query := new(mdns.Msg)
	query.SetQuestion(mdns.CanonicalName(zone.Name), mdns.TypeAXFR)
	if ixfr {
		query.Question[0].Qtype = mdns.TypeIXFR
		query.Ns = []mdns.RR{&mdns.SOA{
			Hdr: mdns.RR_Header{Name: mdns.CanonicalName(zone.Name), Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: zone.SOATTL},
			Ns:  mdns.CanonicalName(zone.MName), Mbox: mdns.CanonicalName(zone.RName), Serial: zone.Serial,
			Refresh: zone.Refresh, Retry: zone.Retry, Expire: zone.Expire, Minttl: zone.MinimumTTL,
		}}
	}
	query.SetTsig(keyName, algorithm, 300, time.Now().UTC().Unix())
	transfer := &mdns.Transfer{
		Conn: &mdns.Conn{Conn: connection}, ReadTimeout: 10 * time.Second,
		WriteTimeout: 5 * time.Second, TsigSecret: map[string]string{keyName: secret},
	}
	envelopes, err := transfer.In(query, endpoint)
	if err != nil {
		return nil, err
	}
	records := make([]mdns.RR, 0)
	bytes := 0
	for {
		select {
		case <-ctx.Done():
			_ = transfer.Close()
			return nil, ctx.Err()
		case envelope, ok := <-envelopes:
			if !ok {
				return records, nil
			}
			if envelope == nil || envelope.Error != nil {
				if envelope == nil {
					return nil, errors.New("dns: master returned an empty transfer envelope")
				}
				return nil, envelope.Error
			}
			records = append(records, envelope.RR...)
			for _, record := range envelope.RR {
				bytes += len(record.String())
			}
			if len(records) > maxSecondaryTransferRecords || bytes > maxSecondaryTransferBytes {
				_ = transfer.Close()
				return nil, errors.New("dns: secondary transfer exceeds the record limit")
			}
		}
	}
}

func applySecondaryTransfer(zone Zone, current, transfer []mdns.RR) (SecondarySnapshot, error) {
	if len(transfer) == 0 {
		return SecondarySnapshot{}, errors.New("dns: empty secondary transfer")
	}
	zoneName := mdns.CanonicalName(zone.Name)
	latestSOA, ok := transfer[0].(*mdns.SOA)
	if !ok || mdns.CanonicalName(latestSOA.Hdr.Name) != zoneName || validateSecondaryRR(zoneName, latestSOA) != nil {
		return SecondarySnapshot{}, errors.New("dns: secondary transfer does not begin with the zone SOA")
	}
	if zone.SerialKnown && latestSOA.Serial != zone.Serial && !serialNumberGreater(latestSOA.Serial, zone.Serial) {
		return SecondarySnapshot{}, errors.New("dns: master returned a stale or ambiguous zone serial")
	}
	if len(transfer) == 1 {
		if !zone.SerialKnown || latestSOA.Serial != zone.Serial {
			return SecondarySnapshot{}, errors.New("dns: incomplete no-change IXFR response")
		}
		return SecondarySnapshot{Zone: zone, NoChange: true}, nil
	}
	if oldSOA, isIXFR := transfer[1].(*mdns.SOA); isIXFR && oldSOA.Serial != latestSOA.Serial {
		if !zone.SerialKnown {
			return SecondarySnapshot{}, errors.New("dns: IXFR cannot be applied without a known current serial")
		}
		return applyIXFR(zone, current, transfer, latestSOA)
	}
	snapshot, err := applyAXFR(zone, transfer, latestSOA)
	if err == nil && zone.SerialKnown && latestSOA.Serial == zone.Serial && !sameSecondaryRRSet(current, snapshot.Records) {
		return SecondarySnapshot{}, errors.New("dns: AXFR changed zone data without advancing its serial")
	}
	return snapshot, err
}

func applyAXFR(zone Zone, transfer []mdns.RR, soa *mdns.SOA) (SecondarySnapshot, error) {
	zoneName := mdns.CanonicalName(zone.Name)
	last, ok := transfer[len(transfer)-1].(*mdns.SOA)
	if !ok || last.Serial != soa.Serial || mdns.CanonicalName(last.Hdr.Name) != zoneName || validateSecondaryRR(zoneName, last) != nil {
		return SecondarySnapshot{}, errors.New("dns: AXFR does not end with its matching zone SOA")
	}
	records := make([]mdns.RR, 0, len(transfer)-2)
	for _, record := range transfer[1 : len(transfer)-1] {
		if err := validateSecondaryRR(zoneName, record); err != nil {
			return SecondarySnapshot{}, err
		}
		if record.Header().Rrtype == mdns.TypeSOA {
			return SecondarySnapshot{}, errors.New("dns: AXFR contains an unexpected SOA record")
		}
		records = append(records, mdns.Copy(record))
	}
	return SecondarySnapshot{Zone: secondarySOAZone(zone, soa), Records: records}, nil
}

func applyIXFR(zone Zone, current, transfer []mdns.RR, latestSOA *mdns.SOA) (SecondarySnapshot, error) {
	oldSOA, ok := transfer[1].(*mdns.SOA)
	if !ok || validateSecondaryRR(mdns.CanonicalName(zone.Name), oldSOA) != nil || oldSOA.Serial != zone.Serial {
		return SecondarySnapshot{}, errors.New("dns: IXFR does not begin with the stored zone serial")
	}
	if len(current) > maxSecondaryTransferRecords {
		return SecondarySnapshot{}, errors.New("dns: current secondary zone exceeds the record limit")
	}
	set := make(map[string]mdns.RR, len(current))
	for _, record := range current {
		if err := validateSecondaryRR(mdns.CanonicalName(zone.Name), record); err != nil || record.Header().Rrtype == mdns.TypeSOA {
			return SecondarySnapshot{}, errors.New("dns: stored secondary snapshot is invalid")
		}
		set[secondaryRRKey(record)] = mdns.Copy(record)
	}
	deleting := true
	currentSerial := oldSOA.Serial
	for i := 2; i < len(transfer); i++ {
		record := transfer[i]
		if soa, ok := record.(*mdns.SOA); ok {
			if validateSecondaryRR(mdns.CanonicalName(zone.Name), soa) != nil || mdns.CanonicalName(soa.Hdr.Name) != mdns.CanonicalName(zone.Name) {
				return SecondarySnapshot{}, errors.New("dns: IXFR contains an out-of-zone SOA")
			}
			if i == len(transfer)-1 && !deleting && soa.Serial == latestSOA.Serial && currentSerial == latestSOA.Serial {
				ordered := make([]mdns.RR, 0, len(set))
				for _, rr := range set {
					ordered = append(ordered, rr)
				}
				sort.Slice(ordered, func(i, j int) bool { return secondaryRRKey(ordered[i]) < secondaryRRKey(ordered[j]) })
				return SecondarySnapshot{Zone: secondarySOAZone(zone, latestSOA), Records: ordered}, nil
			}
			if deleting {
				if soa.Serial == currentSerial || !serialNumberGreater(soa.Serial, currentSerial) {
					return SecondarySnapshot{}, errors.New("dns: IXFR contains an invalid serial transition")
				}
				currentSerial = soa.Serial
			} else {
				if soa.Serial != currentSerial {
					return SecondarySnapshot{}, errors.New("dns: IXFR serial chain is discontinuous")
				}
			}
			deleting = !deleting
			continue
		}
		if err := validateSecondaryRR(mdns.CanonicalName(zone.Name), record); err != nil {
			return SecondarySnapshot{}, err
		}
		key := secondaryRRKey(record)
		if deleting {
			if _, exists := set[key]; !exists {
				return SecondarySnapshot{}, errors.New("dns: IXFR delete record is absent from the stored snapshot")
			}
			delete(set, key)
		} else {
			set[key] = mdns.Copy(record)
		}
	}
	return SecondarySnapshot{}, errors.New("dns: IXFR does not end with the current zone SOA")
}

func sameSecondaryRRSet(left, right []mdns.RR) bool {
	if len(left) != len(right) {
		return false
	}
	leftSet := make(map[string]struct{}, len(left))
	for _, record := range left {
		leftSet[secondaryRRKey(record)] = struct{}{}
	}
	for _, record := range right {
		if _, exists := leftSet[secondaryRRKey(record)]; !exists {
			return false
		}
	}
	return true
}

func secondarySOAZone(zone Zone, soa *mdns.SOA) Zone {
	zone.Serial = soa.Serial
	zone.SerialKnown = true
	zone.MName, zone.RName = mdns.CanonicalName(soa.Ns), mdns.CanonicalName(soa.Mbox)
	zone.Refresh, zone.Retry, zone.Expire = soa.Refresh, soa.Retry, soa.Expire
	zone.SOATTL, zone.MinimumTTL = soa.Hdr.Ttl, soa.Minttl
	return zone
}

func validateSecondaryRR(zoneName string, record mdns.RR) error {
	if record == nil || record.Header().Class != mdns.ClassINET ||
		!mdns.IsSubDomain(zoneName, mdns.CanonicalName(record.Header().Name)) || record.Header().Rrtype == mdns.TypeOPT ||
		record.Header().Rrtype == mdns.TypeTSIG || record.Header().Rrtype == mdns.TypeAXFR ||
		record.Header().Rrtype == mdns.TypeIXFR || record.Header().Rrtype == mdns.TypeMAILA ||
		record.Header().Rrtype == mdns.TypeMAILB || record.Header().Rrtype == mdns.TypeANY {
		return errors.New("dns: transfer contains an invalid or out-of-zone resource record")
	}
	return nil
}

func secondaryRRKey(record mdns.RR) string {
	buffer := make([]byte, mdns.MaxMsgSize)
	n, err := mdns.PackRR(record, buffer, 0, nil, true)
	if err != nil {
		return record.String()
	}
	return string(buffer[:n])
}
