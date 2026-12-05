// Package dns implements the DNS data plane. Its authoritative handler is
// independent of listener setup so Do53 and DoH transports share the same
// answer path.
package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"golang.org/x/net/idna"
)

var (
	// ErrNoSource means no zone source was configured.
	ErrNoSource = errors.New("dns: authoritative zone source is required")
)

// ZoneSource supplies active authoritative zones and their records.
type ZoneSource interface {
	AuthoritativeZone(context.Context, string) (Zone, bool, error)
	ZoneRecords(context.Context, int64) ([]Record, error)
}

// Zone contains the SOA values needed for authoritative and negative answers.
type Zone struct {
	ID         int64
	Name       string
	Kind       string
	Serial     uint32
	MName      string
	RName      string
	Refresh    uint32
	Retry      uint32
	Expire     uint32
	MinimumTTL uint32
	DefaultTTL uint32
}

// Record is a row from the org-owned records table. RData uses DNS
// presentation format, as required by that table's storage contract.
type Record struct {
	Name     string
	Type     string
	Class    string
	TTL      uint32
	RData    string
	Healthy  bool
	Disabled bool
}

// Authoritative answers DNS query messages from the configured source.
type Authoritative struct {
	source             ZoneSource
	queriesTotal       atomic.Int64
	queryBucketsMu     sync.Mutex
	queryBucketsByHour map[int64]int64
}

// NewAuthoritative creates an authoritative query handler backed by users.db.
func NewAuthoritative(db *database.DB) *Authoritative {
	return NewAuthoritativeWithSource(databaseSource{db: db})
}

// NewAuthoritativeWithSource creates a handler with an injectable source.
func NewAuthoritativeWithSource(source ZoneSource) *Authoritative {
	return &Authoritative{source: source, queryBucketsByHour: make(map[int64]int64)}
}

// Handler adapts the answer engine to miekg/dns server transports.
func (a *Authoritative) Handler() mdns.Handler {
	return mdns.HandlerFunc(a.ServeDNS)
}

// ServeDNS writes one authoritative DNS response. Database requests are
// bounded even when the transport does not supply a request context.
func (a *Authoritative) ServeDNS(w mdns.ResponseWriter, request *mdns.Msg) {
	ctx, cancel := context.WithTimeout(context.Background(), database.TimeoutComplex)
	defer cancel()
	response := a.Answer(ctx, request)
	if response == nil {
		response = new(mdns.Msg)
		response.SetRcode(request, mdns.RcodeServerFailure)
	}
	_ = w.WriteMsg(response)
}

// Answer resolves a single DNS question against the closest active,
// ownership-verified primary or secondary zone. It does not recurse or
// forward; those roles are separate data-plane components.
func (a *Authoritative) Answer(ctx context.Context, request *mdns.Msg) *mdns.Msg {
	if request == nil {
		return nil
	}
	a.recordQuery(time.Now().UTC())
	if request.Opcode != mdns.OpcodeQuery || len(request.Question) != 1 {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	question := request.Question[0]
	qname, err := canonicalName(question.Name)
	if err != nil || question.Qclass != mdns.ClassINET && question.Qclass != mdns.ClassANY {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	if a == nil || a.source == nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, false)
	}

	zone, found, err := a.source.AuthoritativeZone(ctx, qname)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, false)
	}
	if !found {
		return rcodeResponse(request, mdns.RcodeRefused, false)
	}
	zoneName, err := canonicalName(zone.Name)
	if err != nil || !mdns.IsSubDomain(zoneName, qname) {
		return rcodeResponse(request, mdns.RcodeServerFailure, false)
	}
	records, err := a.source.ZoneRecords(ctx, zone.ID)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, false)
	}

	answer := new(mdns.Msg)
	answer.SetReply(request)
	answer.Authoritative = true
	answer.RecursionAvailable = false
	if question.Qtype == mdns.TypeAXFR || question.Qtype == mdns.TypeIXFR || question.Qtype == mdns.TypeOPT {
		answer.Rcode = mdns.RcodeRefused
		return answer
	}

	parsed, err := usableRecords(records, zoneName)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	if question.Qtype == mdns.TypeSOA && qname == zoneName {
		soa, err := zoneSOA(zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		answer.Answer = append(answer.Answer, soa)
		return answer
	}
	selected, exists := selectAnswer(parsed, qname, zoneName, question.Qtype)
	if !exists {
		answer.Rcode = mdns.RcodeNameError
		if addNegativeSOA(answer, zone) != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return answer
	}

	if question.Qtype == mdns.TypeANY {
		hinfo, err := minimalANY(qname, zone.DefaultTTL)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		answer.Answer = append(answer.Answer, hinfo)
		return answer
	}
	if len(selected) == 0 {
		if addNegativeSOA(answer, zone) != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return answer
	}
	for _, rr := range selected {
		copy := mdns.Copy(rr)
		copy.Header().Name = qname
		answer.Answer = append(answer.Answer, copy)
	}
	return answer
}

// QueriesTotal reports the number of DNS questions processed by this engine.
func (a *Authoritative) QueriesTotal() int64 {
	if a == nil {
		return 0
	}
	return a.queriesTotal.Load()
}

// QueriesLast24Hours returns counts from the current and preceding 23 UTC
// hourly buckets, including the current partial hour.
func (a *Authoritative) QueriesLast24Hours(now time.Time) int64 {
	if a == nil {
		return 0
	}
	currentHour := now.UTC().Truncate(time.Hour).Unix()
	cutoff := currentHour - int64(23*time.Hour/time.Second)
	a.queryBucketsMu.Lock()
	defer a.queryBucketsMu.Unlock()
	var total int64
	for hour, queries := range a.queryBucketsByHour {
		if hour < cutoff {
			delete(a.queryBucketsByHour, hour)
			continue
		}
		if hour <= currentHour {
			total += queries
		}
	}
	return total
}

func (a *Authoritative) recordQuery(at time.Time) {
	if a == nil {
		return
	}
	hour := at.UTC().Truncate(time.Hour).Unix()
	a.queriesTotal.Add(1)
	a.queryBucketsMu.Lock()
	a.queryBucketsByHour[hour]++
	cutoff := hour - int64(23*time.Hour/time.Second)
	for bucketHour := range a.queryBucketsByHour {
		if bucketHour < cutoff {
			delete(a.queryBucketsByHour, bucketHour)
		}
	}
	a.queryBucketsMu.Unlock()
}

type storedRR struct {
	rr   mdns.RR
	name string
}

func usableRecords(records []Record, zoneName string) ([]storedRR, error) {
	result := make([]storedRR, 0, len(records))
	for _, record := range records {
		if record.Disabled || !record.Healthy {
			continue
		}
		owner, err := recordOwner(record.Name, zoneName)
		if err != nil {
			return nil, err
		}
		if !mdns.IsSubDomain(zoneName, owner) {
			continue
		}
		typ := strings.ToUpper(strings.TrimSpace(record.Type))
		if typ == "" || strings.TrimSpace(record.RData) == "" {
			return nil, errors.New("dns: stored record is missing type or rdata")
		}
		class := strings.ToUpper(strings.TrimSpace(record.Class))
		if class == "" {
			class = "IN"
		}
		rr, err := mdns.NewRR(fmt.Sprintf("%s %d %s %s %s", owner, record.TTL, class, typ, record.RData))
		if err != nil {
			return nil, fmt.Errorf("dns: parse stored %s record: %w", typ, err)
		}
		result = append(result, storedRR{rr: rr, name: owner})
	}
	return result, nil
}

func selectAnswer(records []storedRR, qname, zoneName string, qtype uint16) ([]mdns.RR, bool) {
	byName := make(map[string][]mdns.RR, len(records))
	existingNames := map[string]struct{}{zoneName: {}}
	for _, record := range records {
		byName[record.name] = append(byName[record.name], record.rr)
		for name := record.name; mdns.IsSubDomain(zoneName, name); name = parentName(name) {
			existingNames[name] = struct{}{}
			if name == zoneName {
				break
			}
		}
	}
	node := byName[qname]
	if _, exists := existingNames[qname]; exists {
		return recordsForType(node, qtype), true
	}
	// RFC 4592 requires empty non-terminals to participate in closest-encloser
	// selection. Once that closest name is found, synthesis uses only its
	// immediate wildcard child; a missing wildcard must not fall back to a
	// wildcard at a less-specific ancestor.
	for ancestor := parentName(qname); mdns.IsSubDomain(zoneName, ancestor); ancestor = parentName(ancestor) {
		if ancestor == "" {
			break
		}
		if _, exists := existingNames[ancestor]; !exists {
			continue
		}
		wildcard := "*." + ancestor
		if _, exists := existingNames[wildcard]; !exists {
			return nil, false
		}
		return recordsForType(byName[wildcard], qtype), true
	}
	return nil, false
}

func recordsForType(records []mdns.RR, qtype uint16) []mdns.RR {
	var cname []mdns.RR
	var matching []mdns.RR
	for _, rr := range records {
		switch rr.Header().Rrtype {
		case mdns.TypeCNAME:
			cname = append(cname, rr)
		default:
			if qtype == mdns.TypeANY || rr.Header().Rrtype == qtype {
				matching = append(matching, rr)
			}
		}
	}
	if qtype == mdns.TypeCNAME {
		return cname
	}
	if len(cname) != 0 {
		return cname
	}
	return matching
}

func addNegativeSOA(message *mdns.Msg, zone Zone) error {
	soa, err := zoneSOA(zone)
	if err != nil {
		return err
	}
	message.Ns = append(message.Ns, soa)
	return nil
}

func zoneSOA(zone Zone) (*mdns.SOA, error) {
	name, err := canonicalName(zone.Name)
	if err != nil {
		return nil, err
	}
	mname := zone.MName
	if strings.TrimSpace(mname) == "" {
		mname = "ns." + name
		if name == "." {
			mname = "ns."
		}
	}
	mname, err = recordOwner(mname, name)
	if err != nil {
		return nil, err
	}
	rname := zone.RName
	if strings.TrimSpace(rname) == "" {
		rname = "hostmaster." + name
		if name == "." {
			rname = "hostmaster."
		}
	}
	rname, err = recordOwner(rname, name)
	if err != nil {
		return nil, err
	}
	ttl := zone.MinimumTTL
	if ttl == 0 {
		ttl = 3600
	}
	return &mdns.SOA{
		Hdr:     mdns.RR_Header{Name: name, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: ttl},
		Ns:      mname,
		Mbox:    rname,
		Serial:  zone.Serial,
		Refresh: defaultUint32(zone.Refresh, 86400),
		Retry:   defaultUint32(zone.Retry, 7200),
		Expire:  defaultUint32(zone.Expire, 3600000),
		Minttl:  ttl,
	}, nil
}

func minimalANY(qname string, ttl uint32) (mdns.RR, error) {
	if ttl == 0 {
		ttl = 3600
	}
	return mdns.NewRR(fmt.Sprintf("%s %d IN HINFO \"RFC8482\" \"\"", qname, ttl))
}

func rcodeResponse(request *mdns.Msg, rcode int, authoritative bool) *mdns.Msg {
	response := new(mdns.Msg)
	response.SetRcode(request, rcode)
	response.Authoritative = authoritative
	response.RecursionAvailable = false
	return response
}

func canonicalName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", errors.New("dns: empty name")
	}
	if trimmed == "." {
		return ".", nil
	}
	labels := strings.Split(strings.TrimSuffix(trimmed, "."), ".")
	for i, label := range labels {
		if label == "" {
			return "", errors.New("dns: invalid empty label")
		}
		if !isASCII(label) {
			ascii, err := idna.Lookup.ToASCII(label)
			if err != nil {
				return "", fmt.Errorf("dns: invalid internationalized label: %w", err)
			}
			labels[i] = ascii
		} else {
			for _, char := range label {
				isLower := char >= 'a' && char <= 'z'
				isUpper := char >= 'A' && char <= 'Z'
				isDigit := char >= '0' && char <= '9'
				if !isLower && !isUpper && !isDigit && char != '-' && char != '_' {
					return "", errors.New("dns: invalid ASCII label")
				}
			}
			labels[i] = strings.ToLower(label)
		}
		if len(labels[i]) > 63 {
			return "", errors.New("dns: label exceeds 63 octets")
		}
	}
	canonical := mdns.Fqdn(strings.Join(labels, "."))
	if _, ok := mdns.IsDomainName(canonical); !ok {
		return "", errors.New("dns: invalid name")
	}
	return canonical, nil
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func recordOwner(owner, zoneName string) (string, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" || owner == "@" {
		return zoneName, nil
	}
	absolute := strings.HasSuffix(owner, ".")
	plain := strings.TrimSuffix(owner, ".")
	wildcard := strings.HasPrefix(plain, "*.")
	if wildcard {
		plain = strings.TrimPrefix(plain, "*.")
	}
	canonical, err := canonicalName(plain)
	if err != nil {
		return "", err
	}
	if !absolute && canonical != zoneName && !mdns.IsSubDomain(zoneName, canonical) {
		canonical, err = canonicalName(strings.TrimSuffix(canonical, ".") + "." + strings.TrimSuffix(zoneName, "."))
		if err != nil {
			return "", err
		}
	}
	if wildcard {
		canonical = "*." + canonical
	}
	return canonical, nil
}

func parentName(name string) string {
	labels := mdns.SplitDomainName(name)
	if len(labels) <= 1 {
		return ""
	}
	return mdns.Fqdn(strings.Join(labels[1:], "."))
}

func defaultUint32(value, fallback uint32) uint32 {
	if value == 0 {
		return fallback
	}
	return value
}

type databaseSource struct {
	db *database.DB
}

func (s databaseSource) AuthoritativeZone(ctx context.Context, qname string) (Zone, bool, error) {
	if s.db == nil {
		return Zone{}, false, ErrNoSource
	}
	candidates := zoneCandidates(qname)
	placeholders := strings.TrimRight(strings.Repeat("?,", len(candidates)), ",")
	args := make([]any, len(candidates))
	for i, candidate := range candidates {
		args[i] = candidate
	}
	query := `
		SELECT id, name, kind, serial, soa_mname, soa_rname, refresh, retry,
		       expire, minimum_ttl, default_ttl
		FROM zones
		WHERE status = 'active' AND verified_at IS NOT NULL
		  AND kind IN ('primary', 'secondary')
		  AND lower(name) IN (` + placeholders + `)`
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, query, args...)
	if err != nil {
		return Zone{}, false, database.HandleQueryError(err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var best Zone
	bestLength := -1
	for rows.Next() {
		var zone Zone
		var serial, refresh, retry, expire, minimum, defaultTTL int64
		if err := rows.Scan(&zone.ID, &zone.Name, &zone.Kind, &serial, &zone.MName, &zone.RName, &refresh, &retry, &expire, &minimum, &defaultTTL); err != nil {
			return Zone{}, false, database.HandleQueryError(err)
		}
		zone.Serial = uint32(serial)
		zone.Refresh, zone.Retry, zone.Expire = uint32(refresh), uint32(retry), uint32(expire)
		zone.MinimumTTL, zone.DefaultTTL = uint32(minimum), uint32(defaultTTL)
		name, err := canonicalName(zone.Name)
		if err != nil {
			return Zone{}, false, fmt.Errorf("dns: invalid stored zone name: %w", err)
		}
		if mdns.IsSubDomain(name, qname) && len(name) > bestLength {
			best, bestLength = zone, len(name)
		}
	}
	if err := rows.Err(); err != nil {
		return Zone{}, false, database.HandleQueryError(err)
	}
	return best, bestLength >= 0, nil
}

func zoneCandidates(qname string) []string {
	if qname == "." {
		return []string{".", ""}
	}
	labels := mdns.SplitDomainName(qname)
	seen := make(map[string]struct{}, len(labels)*4)
	var candidates []string
	add := func(name string) {
		name = strings.ToLower(name)
		if _, exists := seen[name]; exists {
			return
		}
		seen[name] = struct{}{}
		candidates = append(candidates, name)
	}
	for i := range labels {
		suffix := strings.Join(labels[i:], ".")
		add(suffix)
		add(mdns.Fqdn(suffix))
		if unicodeName, err := idna.Lookup.ToUnicode(suffix); err == nil {
			add(unicodeName)
			add(mdns.Fqdn(unicodeName))
		}
	}
	return candidates
}

func (s databaseSource) ZoneRecords(ctx context.Context, zoneID int64) ([]Record, error) {
	if s.db == nil {
		return nil, ErrNoSource
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `
		SELECT name, type, class, ttl, rdata, healthy, disabled
		FROM records WHERE zone_id = ?`, zoneID)
	if err != nil {
		return nil, database.HandleQueryError(err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var records []Record
	for rows.Next() {
		var record Record
		var ttl, healthy, disabled int64
		if err := rows.Scan(&record.Name, &record.Type, &record.Class, &ttl, &record.RData, &healthy, &disabled); err != nil {
			return nil, database.HandleQueryError(err)
		}
		record.TTL, record.Healthy, record.Disabled = uint32(ttl), healthy != 0, disabled != 0
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, database.HandleQueryError(err)
	}
	return records, nil
}
