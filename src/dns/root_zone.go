package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/netaddr"
)

const (
	maxRootZoneRecords   = 200000
	maxRootZoneBytes     = 64 << 20
	initialRootZoneRetry = 5 * time.Minute
)

var ErrInvalidRootZone = errors.New("dns: invalid root zone")

type RootZone struct {
	Records   []mdns.RR
	SOA       *mdns.SOA
	Refreshed time.Time
	Expires   time.Time
}

func (m *RootHintsManager) fetchAndPublishRootZone(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if m.fetchRootZone == nil {
		return ErrInvalidRootZone
	}
	zone, err := m.fetchRootZone(ctx)
	if err == nil && zone != nil {
		m.mu.Lock()
		m.rootZone = zone
		m.rootZoneRetryAt = time.Time{}
		m.mu.Unlock()
		return nil
	}
	if err == nil {
		err = ErrInvalidRootZone
	}
	m.mu.Lock()
	retry := initialRootZoneRetry
	if m.rootZone != nil && m.rootZone.SOA.Retry > 0 {
		retry = time.Duration(m.rootZone.SOA.Retry) * time.Second
	}
	m.rootZoneRetryAt = m.currentTime().Add(retry)
	m.mu.Unlock()
	return fmt.Errorf("dns: hyperlocal root transfer failed: %w", err)
}

func fetchAndValidateRootZone(ctx context.Context, anchors []*mdns.DS, now time.Time) (*RootZone, error) {
	var lastErr error
	for _, endpoint := range rootZoneTransferEndpoints() {
		addresses, err := rootZoneEndpointAddresses(ctx, endpoint)
		if err != nil {
			lastErr = err
			continue
		}
		for _, address := range addresses {
			records, err := fetchRootZone(ctx, address)
			if err != nil {
				lastErr = err
				continue
			}
			zone, err := validateRootZone(records, anchors, now)
			if err != nil {
				lastErr = err
				continue
			}
			return zone, nil
		}
	}
	if lastErr == nil {
		lastErr = ErrInvalidRootZone
	}
	return nil, lastErr
}

func (m *RootHintsManager) refreshRootZoneIfDue(ctx context.Context) error {
	if m == nil {
		return ErrInvalidRootZone
	}
	if !m.refreshMu.TryLock() {
		return nil
	}
	defer m.refreshMu.Unlock()
	return m.refreshRootZoneIfDueLocked(ctx)
}

func (m *RootHintsManager) refreshRootZoneIfDueLocked(ctx context.Context) error {
	m.mu.RLock()
	now := m.currentTime()
	due := m.rootZoneNeedsRefresh(now)
	m.mu.RUnlock()
	if !due {
		return nil
	}
	return m.fetchAndPublishRootZone(ctx)
}

func (m *RootHintsManager) rootZoneNeedsRefresh(now time.Time) bool {
	if !m.rootZoneRetryAt.IsZero() && now.Before(m.rootZoneRetryAt) {
		return false
	}
	return m.rootZone == nil || !now.Before(m.rootZone.Refreshed.Add(time.Duration(m.rootZone.SOA.Refresh)*time.Second))
}

func (m *RootHintsManager) localRootExchange(request *mdns.Msg) (*mdns.Msg, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.RLock()
	zone := m.rootZone
	now := m.currentTime()
	due := zone != nil && m.rootZoneNeedsRefresh(now)
	m.mu.RUnlock()
	response, ok := zone.exchange(request, now)
	if due && m.refreshMu.TryLock() {
		go func() {
			defer m.refreshMu.Unlock()
			_ = m.refreshRootZoneIfDueLocked(context.Background())
		}()
	}
	return response, ok
}

func (m *RootHintsManager) currentTime() time.Time {
	if m.now != nil {
		return m.now().UTC()
	}
	return time.Now().UTC()
}

func fetchRootZone(ctx context.Context, address netip.Addr) ([]mdns.RR, error) {
	server := net.JoinHostPort(address.String(), "53")
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = connection.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	query := new(mdns.Msg)
	query.SetQuestion(".", mdns.TypeAXFR)
	transfer := &mdns.Transfer{Conn: &mdns.Conn{Conn: connection}, ReadTimeout: 10 * time.Second, WriteTimeout: 5 * time.Second}
	envelopes, err := transfer.In(query, server)
	if err != nil {
		return nil, err
	}
	var records []mdns.RR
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
					return nil, errors.New("dns: root transfer returned an empty envelope")
				}
				return nil, envelope.Error
			}
			for _, record := range envelope.RR {
				records = append(records, mdns.Copy(record))
				bytes += len(record.String())
			}
			if len(records) > maxRootZoneRecords || bytes > maxRootZoneBytes {
				_ = transfer.Close()
				return nil, errors.New("dns: root transfer exceeds configured bounds")
			}
		}
	}
}

func validateRootZone(records []mdns.RR, anchors []*mdns.DS, now time.Time) (*RootZone, error) {
	if len(records) < 3 || len(records) > maxRootZoneRecords {
		return nil, ErrInvalidRootZone
	}
	first, firstOK := records[0].(*mdns.SOA)
	last, lastOK := records[len(records)-1].(*mdns.SOA)
	if !firstOK || !lastOK || first.Serial != last.Serial ||
		!strings.EqualFold(mdns.CanonicalName(first.Hdr.Name), ".") ||
		!strings.EqualFold(mdns.CanonicalName(last.Hdr.Name), ".") || first.Expire == 0 || first.Refresh == 0 || first.Expire <= first.Refresh {
		return nil, fmt.Errorf("%w: transfer boundaries or SOA timers are invalid", ErrInvalidRootZone)
	}
	zoneRecords := make([]mdns.RR, 0, len(records)-1)
	for _, record := range records[:len(records)-1] {
		if err := validateSecondaryRR(".", record); err != nil {
			return nil, fmt.Errorf("%w: transfer contains invalid data", ErrInvalidRootZone)
		}
		if record.Header().Rrtype == mdns.TypeSOA && record != first {
			return nil, fmt.Errorf("%w: unexpected SOA record", ErrInvalidRootZone)
		}
		zoneRecords = append(zoneRecords, mdns.Copy(record))
	}
	keys, signatures := rootDNSKEYAnswer(&mdns.Msg{Answer: zoneRecords})
	if err := validateRootDNSKEYSetWithAnchors(keys, signatures, anchors, now); err != nil {
		return nil, fmt.Errorf("%w: DNSKEY set is not anchored", ErrInvalidRootZone)
	}
	groups := make(map[string][]mdns.RR)
	for _, record := range zoneRecords {
		if record.Header().Rrtype == mdns.TypeRRSIG {
			continue
		}
		key := strings.ToLower(mdns.CanonicalName(record.Header().Name)) + "|" + fmt.Sprint(record.Header().Rrtype)
		groups[key] = append(groups[key], record)
	}
	glueNames, delegationNames := rootZoneIndexNames(zoneRecords)
	for _, rrset := range groups {
		owner, rrtype := rrset[0].Header().Name, rrset[0].Header().Rrtype
		if (rrtype == mdns.TypeA || rrtype == mdns.TypeAAAA) && glueNames[strings.ToLower(mdns.CanonicalName(owner))] {
			continue
		}
		if rrtype == mdns.TypeNS && delegationNames[strings.ToLower(mdns.CanonicalName(owner))] {
			continue
		}
		matching := make([]*mdns.RRSIG, 0)
		for _, record := range zoneRecords {
			if signature, ok := record.(*mdns.RRSIG); ok && signature.TypeCovered == rrtype &&
				strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), mdns.CanonicalName(owner)) {
				matching = append(matching, signature)
			}
		}
		if err := ValidateRRSet(rrset, matching, keys, now); err != nil {
			return nil, fmt.Errorf("%w: DNSSEC validation failed for %s type %d", ErrInvalidRootZone, owner, rrtype)
		}
	}
	soa := mdns.Copy(first).(*mdns.SOA)
	return &RootZone{Records: zoneRecords, SOA: soa, Refreshed: now.UTC(), Expires: now.UTC().Add(time.Duration(soa.Expire) * time.Second)}, nil
}

func rootZoneIndexNames(records []mdns.RR) (map[string]bool, map[string]bool) {
	glueNames := make(map[string]bool)
	delegationNames := make(map[string]bool)
	for _, record := range records {
		if nameserver, ok := record.(*mdns.NS); ok {
			owner := strings.ToLower(mdns.CanonicalName(nameserver.Hdr.Name))
			if owner != "." {
				delegationNames[owner] = true
			}
			glueNames[strings.ToLower(mdns.CanonicalName(nameserver.Ns))] = true
		}
	}
	return glueNames, delegationNames
}

func (z *RootZone) exchange(request *mdns.Msg, now time.Time) (*mdns.Msg, bool) {
	if z == nil || z.SOA == nil || !now.Before(z.Expires) || request == nil || len(request.Question) != 1 {
		return nil, false
	}
	question := request.Question[0]
	name := mdns.CanonicalName(question.Name)
	response := new(mdns.Msg)
	response.SetReply(request)
	response.Authoritative = true
	if name == "." {
		z.appendRRset(response, 0, ".", question.Qtype)
		return response, true
	}
	delegation := z.closestDelegation(name)
	if delegation != "" {
		if strings.EqualFold(name, delegation) && question.Qtype == mdns.TypeDS {
			z.appendRRset(response, 0, delegation, mdns.TypeDS)
			if len(response.Answer) == 0 {
				return z.negativeResponse(request, name, question.Qtype, now)
			}
			return response, true
		}
		response.Authoritative = false
		z.appendRRset(response, 1, delegation, mdns.TypeNS)
		for _, record := range response.Ns {
			ns, ok := record.(*mdns.NS)
			if !ok || !mdns.IsSubDomain(delegation, mdns.CanonicalName(ns.Ns)) {
				continue
			}
			z.appendRRset(response, 2, ns.Ns, mdns.TypeA)
			z.appendRRset(response, 2, ns.Ns, mdns.TypeAAAA)
		}
		return response, true
	}
	z.appendRRset(response, 0, name, question.Qtype)
	if len(response.Answer) > 0 {
		return response, true
	}
	return z.negativeResponse(request, name, question.Qtype, now)
}

func (z *RootZone) closestDelegation(name string) string {
	best := ""
	for _, record := range z.Records {
		ns, ok := record.(*mdns.NS)
		if !ok {
			continue
		}
		owner := mdns.CanonicalName(ns.Hdr.Name)
		if owner != "." && mdns.IsSubDomain(owner, name) &&
			(best == "" || mdns.CountLabel(owner) > mdns.CountLabel(best)) {
			best = owner
		}
	}
	return best
}

func (z *RootZone) appendRRset(message *mdns.Msg, section int, owner string, rrtype uint16) {
	for _, record := range z.Records {
		if strings.EqualFold(mdns.CanonicalName(record.Header().Name), mdns.CanonicalName(owner)) && record.Header().Rrtype == rrtype {
			appendRootZoneRecord(message, section, mdns.Copy(record))
		}
	}
	for _, record := range z.Records {
		signature, ok := record.(*mdns.RRSIG)
		if ok && signature.TypeCovered == rrtype && strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), mdns.CanonicalName(owner)) {
			appendRootZoneRecord(message, section, mdns.Copy(record))
		}
	}
}

func (z *RootZone) negativeResponse(request *mdns.Msg, name string, rrtype uint16, now time.Time) (*mdns.Msg, bool) {
	message := new(mdns.Msg)
	message.SetReply(request)
	message.Authoritative = true
	z.appendRRset(message, 1, ".", mdns.TypeSOA)
	ownerExists := make(map[string]bool)
	var nsecs []*mdns.NSEC
	for _, record := range z.Records {
		ownerExists[strings.ToLower(mdns.CanonicalName(record.Header().Name))] = true
		if nsec, ok := record.(*mdns.NSEC); ok {
			nsecs = append(nsecs, nsec)
		}
	}
	var proofs []mdns.RR
	if ownerExists[strings.ToLower(name)] {
		message.Rcode = mdns.RcodeSuccess
		for _, nsec := range nsecs {
			if strings.EqualFold(mdns.CanonicalName(nsec.Hdr.Name), name) {
				proofs = append(proofs, nsec)
				z.appendRRset(message, 1, nsec.Hdr.Name, mdns.TypeNSEC)
				break
			}
		}
	} else {
		message.Rcode = mdns.RcodeNameError
		closest := closestExistingName(".", name, func(candidate string) bool {
			return ownerExists[strings.ToLower(candidate)]
		})
		nextCloser := nextCloserName(name, closest)
		wildcard := "*." + closest
		for _, nsec := range nsecs {
			if nsecCoversAny([]*mdns.NSEC{nsec}, nextCloser) || nsecCoversAny([]*mdns.NSEC{nsec}, wildcard) {
				if !slices.Contains(proofs, mdns.RR(nsec)) {
					proofs = append(proofs, nsec)
					z.appendRRset(message, 1, nsec.Hdr.Name, mdns.TypeNSEC)
				}
			}
		}
	}
	if len(proofs) == 0 || ValidateDenialProof(".", name, rrtype, message.Rcode, proofs,
		sectionSignatures(message.Ns, mdns.TypeNSEC), rootZoneKeys(z.Records), now) != nil {
		return nil, false
	}
	return message, true
}

func appendRootZoneRecord(message *mdns.Msg, section int, record mdns.RR) {
	switch section {
	case 0:
		message.Answer = append(message.Answer, record)
	case 1:
		message.Ns = append(message.Ns, record)
	case 2:
		message.Extra = append(message.Extra, record)
	}
}

func rootZoneKeys(records []mdns.RR) []*mdns.DNSKEY {
	keys, _ := rootDNSKEYAnswer(&mdns.Msg{Answer: records})
	return keys
}

func sectionSignatures(records []mdns.RR, rrtype uint16) []*mdns.RRSIG {
	var signatures []*mdns.RRSIG
	for _, record := range records {
		if signature, ok := record.(*mdns.RRSIG); ok && signature.TypeCovered == rrtype {
			signatures = append(signatures, signature)
		}
	}
	return signatures
}

func rootZoneTransferEndpoints() []string {
	return []string{"xfr.lax.dns.icann.org:53", "xfr.cjr.dns.icann.org:53"}
}

func rootZoneEndpointAddresses(ctx context.Context, endpoint string) ([]netip.Addr, error) {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	result := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if address.IsValid() && netaddr.IsGloballyReachable(address) && !slices.Contains(result, address) {
			result = append(result, address)
		}
	}
	return result, nil
}
