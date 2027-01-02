// Package dns implements the DNS data plane. Its authoritative handler is
// independent of listener setup so Do53 and DoH transports share the same
// answer path.
package dns

import (
	"context"
	"crypto"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	dnstapwire "github.com/dnstap/golang-dnstap"
	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"golang.org/x/net/idna"
)

var (
	// ErrNoSource means no zone source was configured.
	ErrNoSource = errors.New("dns: authoritative zone source is required")
)

const (
	DNSSECSignatureValidity = 24 * time.Hour
	maxDNSUDPPayloadSize    = 1400
)

// ZoneSource supplies active authoritative zones and their records.
type ZoneSource interface {
	AuthoritativeZone(context.Context, string) (Zone, bool, error)
	ZoneRecords(context.Context, int64) ([]Record, error)
}

// ZoneTransferSnapshotSource loads one consistent active-zone revision and
// an optional historical snapshot selected by its serial.
type ZoneTransferSnapshotSource interface {
	ZoneTransferSnapshot(context.Context, int64, uint32, bool) (Zone, []Record, string, bool, error)
}

// Zone contains the SOA values needed for authoritative and negative answers.
type Zone struct {
	ID            int64
	OrgID         int64
	Name          string
	Kind          string
	Serial        uint32
	SerialKnown   bool
	MName         string
	RName         string
	Refresh       uint32
	Retry         uint32
	Expire        uint32
	MinimumTTL    uint32
	SOATTL        uint32
	DefaultTTL    uint32
	MaxRecordTTL  uint32
	DNSSECEnabled bool
	NSEC3         bool
}

// SigningKey is one published DNSKEY and its optional active private signer.
type SigningKey struct {
	Public  *mdns.DNSKEY
	Private crypto.Signer
	Role    string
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
	source                     ZoneSource
	notifyHandler              func(context.Context, string, string) (bool, error)
	updateHandler              func(context.Context, string, string, *mdns.Msg) *mdns.Msg
	sig0UpdateHandler          func(context.Context, string, string, *mdns.Msg, []byte) *mdns.Msg
	updateRateLimiter          func(string, string) bool
	tkeyHandler                func(*mdns.Msg) *mdns.Msg
	updateAuthFailure          func(string, string, string)
	zoneTransferAuthorizer     func(context.Context, string, string) (bool, error)
	zoneTransferPeerAuthorizer func(context.Context, string, string, string) (bool, error)
	zoneTransferAudit          func(string, string, string, string)
	queryAudit                 func(context.Context, QueryAuditEvent)
	dnstapMu                   sync.RWMutex
	dnstapObserver             func(*mdns.Msg, *mdns.Msg, net.Addr, net.Addr, dnstapwire.SocketProtocol, time.Duration)
	dnsClientCertificateAuth   func(context.Context, string) (string, bool, error)
	dnssecKeySource            func(context.Context, Zone) ([]SigningKey, error)
	recursionPolicyMu          sync.RWMutex
	recursiveResolver          func(context.Context, *mdns.Msg) *mdns.Msg
	recursiveCacheAllowed      func(*mdns.Msg) bool
	recursionACL               *RecursionACL
	recursiveCache             *recursiveResponseCache
	cookieManager              *dnsCookieManager
	queriesTotal               atomic.Int64
	queryBucketsMu             sync.Mutex
	queryBucketsByHour         map[int64]int64
}

// QueryAuditEvent contains one privacy-filtered DNS query outcome.
type QueryAuditEvent struct {
	OrgID       int64
	ZoneID      int64
	ClientIP    string
	Transport   string
	QName       string
	QType       string
	QClass      string
	RCode       string
	AnswerCount int
	Answer      []string
	PolicyHit   string
	LatencyUS   int64
}

type queryAuditState struct {
	orgID  int64
	zoneID int64
}

type queryAuditStateKey struct{}

// SetQueryAuditHandler connects completed QUERY responses to local audit storage.
func (a *Authoritative) SetQueryAuditHandler(handler func(context.Context, QueryAuditEvent)) {
	if a != nil {
		a.queryAudit = handler
	}
}

// SetDnstapObserver installs an opt-in observer for complete raw DNS exchanges.
func (a *Authoritative) SetDnstapObserver(observer func(*mdns.Msg, *mdns.Msg, net.Addr, net.Addr, dnstapwire.SocketProtocol, time.Duration)) {
	if a == nil {
		return
	}
	a.dnstapMu.Lock()
	a.dnstapObserver = observer
	a.dnstapMu.Unlock()
}

func (a *Authoritative) reportDnstap(request, response *mdns.Msg, remote, local net.Addr, protocol dnstapwire.SocketProtocol, latency time.Duration) {
	a.dnstapMu.RLock()
	observer := a.dnstapObserver
	a.dnstapMu.RUnlock()
	if observer != nil {
		observer(request, response, remote, local, protocol, latency)
	}
}

// SetDNSClientCertificateAuthenticator validates presented DoT client certificates.
func (a *Authoritative) SetDNSClientCertificateAuthenticator(authenticate func(context.Context, string) (string, bool, error)) {
	if a != nil {
		a.dnsClientCertificateAuth = authenticate
	}
}

// SetDNSSECKeySource supplies published keys and active private signers.
func (a *Authoritative) SetDNSSECKeySource(source func(context.Context, Zone) ([]SigningKey, error)) {
	if a != nil {
		a.dnssecKeySource = source
	}
}

// SetRecursiveResolver enables recursion for clients allowed by the supplied
// ACL. A missing ACL denies every client.
func (a *Authoritative) SetRecursiveResolver(resolver func(context.Context, *mdns.Msg) *mdns.Msg, acl *RecursionACL) {
	if a != nil {
		a.recursionPolicyMu.Lock()
		defer a.recursionPolicyMu.Unlock()
		a.recursiveResolver = resolver
		a.recursionACL = acl
		a.recursiveCache = newRecursiveResponseCache()
	}
}

// SetRecursionACL updates the client policy without changing the resolver.
func (a *Authoritative) SetRecursionACL(acl *RecursionACL) {
	if a != nil {
		a.recursionPolicyMu.Lock()
		defer a.recursionPolicyMu.Unlock()
		a.recursionACL = acl
	}
}

// SetRecursiveCachePolicy controls which recursive answers may enter the cache.
func (a *Authoritative) SetRecursiveCachePolicy(allowed func(*mdns.Msg) bool) {
	if a == nil {
		return
	}
	a.recursionPolicyMu.Lock()
	a.recursiveCacheAllowed = allowed
	a.recursionPolicyMu.Unlock()
}

// InvalidateRecursiveCacheZones removes cached answers at and below each zone.
func (a *Authoritative) InvalidateRecursiveCacheZones(zones []string) {
	if a == nil || len(zones) == 0 {
		return
	}
	a.recursionPolicyMu.RLock()
	cache := a.recursiveCache
	a.recursionPolicyMu.RUnlock()
	cache.invalidateZones(zones)
}

// NewAuthoritative creates an authoritative query handler backed by users.db.
func NewAuthoritative(db *database.DB) *Authoritative {
	return NewAuthoritativeWithSource(databaseSource{db: db})
}

// NewAuthoritativeWithSource creates a handler with an injectable source.
func NewAuthoritativeWithSource(source ZoneSource) *Authoritative {
	return &Authoritative{source: source, queryBucketsByHour: make(map[int64]int64), cookieManager: randomDNSCookieManager()}
}

// Handler adapts the answer engine to miekg/dns server transports.
func (a *Authoritative) Handler() mdns.Handler {
	return mdns.HandlerFunc(a.ServeDNS)
}

// SetUpdateHandler connects authenticated UPDATE messages to the update
// authorization and persistence path before the DNS listeners start.
func (a *Authoritative) SetUpdateHandler(handler func(context.Context, string, string, *mdns.Msg) *mdns.Msg) {
	if a != nil {
		a.updateHandler = handler
	}
}

// SetSIG0UpdateHandler connects SIG(0) updates to authorization with the
// original received DNS wire image.
func (a *Authoritative) SetSIG0UpdateHandler(handler func(context.Context, string, string, *mdns.Msg, []byte) *mdns.Msg) {
	if a != nil {
		a.sig0UpdateHandler = handler
	}
}

// SetUpdateRateLimiter connects authenticated and unauthenticated UPDATE
// requests to the per-client, per-zone rate limit before further processing.
func (a *Authoritative) SetUpdateRateLimiter(limiter func(string, string) bool) {
	if a != nil {
		a.updateRateLimiter = limiter
	}
}

// SetTKEYHandler connects RFC 2930 and RFC 3645 key negotiation to the DNS
// listener before it starts.
func (a *Authoritative) SetTKEYHandler(handler func(*mdns.Msg) *mdns.Msg) {
	if a != nil {
		a.tkeyHandler = handler
	}
}

// SetNotifyHandler connects authenticated NOTIFY requests to the secondary
// zone refresh queue before the DNS listeners start.
func (a *Authoritative) SetNotifyHandler(handler func(context.Context, string, string) (bool, error)) {
	if a != nil {
		a.notifyHandler = handler
	}
}

// SetUpdateAuthFailureHandler connects unauthenticated UPDATE attempts to
// the security audit path. It receives the peer IP, zone name, and a generic
// reason without exposing TSIG key material or provider errors.
func (a *Authoritative) SetUpdateAuthFailureHandler(handler func(string, string, string)) {
	if a != nil {
		a.updateAuthFailure = handler
	}
}

// SetZoneTransferAuthorizer connects TSIG-verified AXFR and IXFR requests to
// the zone's organization-scoped transfer grant.
func (a *Authoritative) SetZoneTransferAuthorizer(handler func(context.Context, string, string) (bool, error)) {
	if a != nil {
		a.zoneTransferAuthorizer = handler
	}
}

// SetZoneTransferPeerAuthorizer authorizes transfers by TSIG grant or source
// IP and receives an empty key name for an unsigned request.
func (a *Authoritative) SetZoneTransferPeerAuthorizer(handler func(context.Context, string, string, string) (bool, error)) {
	if a != nil {
		a.zoneTransferPeerAuthorizer = handler
	}
}

// SetZoneTransferAuditHandler connects transfer outcomes to the security
// audit path without exposing key material or provider errors.
func (a *Authoritative) SetZoneTransferAuditHandler(handler func(string, string, string, string)) {
	if a != nil {
		a.zoneTransferAudit = handler
	}
}

// ServeDNS writes one authoritative DNS response. Database requests are
// bounded even when the transport does not supply a request context.
func (a *Authoritative) ServeDNS(w mdns.ResponseWriter, request *mdns.Msg) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), database.TimeoutComplex)
	defer cancel()
	queryState := &queryAuditState{}
	ctx = context.WithValue(ctx, queryAuditStateKey{}, queryState)
	credentialID := ""
	if address, ok := w.RemoteAddr().(interface{ DNSCredentialFingerprint() string }); ok && address.DNSCredentialFingerprint() != "" {
		if a == nil || a.dnsClientCertificateAuth == nil {
			writeDNSResponse(w, request, rcodeResponse(request, mdns.RcodeRefused, false))
			return
		}
		var authenticated bool
		var err error
		credentialID, authenticated, err = a.dnsClientCertificateAuth(ctx, address.DNSCredentialFingerprint())
		if err != nil {
			writeDNSResponse(w, request, rcodeResponse(request, mdns.RcodeServerFailure, false))
			return
		}
		if !authenticated || credentialID == "" {
			writeDNSResponse(w, request, rcodeResponse(request, mdns.RcodeRefused, false))
			return
		}
	}
	requestWire := takeReceivedDNSWire(w.RemoteAddr(), requestID(request))
	if request != nil && request.Opcode == mdns.OpcodeQuery && len(request.Question) == 1 && request.Question[0].Qtype == mdns.TypeTKEY {
		tkey, ok := requestTKEY(request)
		if !ok {
			writeDNSResponse(w, request, rcodeResponse(request, mdns.RcodeFormatError, false))
			return
		}
		if tkey.Mode == 5 {
			signature := request.IsTsig()
			if signature == nil || w.TsigStatus() != nil ||
				!strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), mdns.CanonicalName(tkey.Hdr.Name)) {
				writeDNSResponse(w, request, rcodeResponse(request, mdns.RcodeNotAuth, false))
				return
			}
		}
		if a == nil || a.tkeyHandler == nil {
			writeDNSResponse(w, request, rcodeResponse(request, mdns.RcodeRefused, false))
			return
		}
		response := a.tkeyHandler(request)
		if response == nil {
			response = rcodeResponse(request, mdns.RcodeServerFailure, false)
		}
		writeDNSResponse(w, request, response)
		return
	}
	if request != nil && request.Opcode == mdns.OpcodeQuery && len(request.Question) == 1 &&
		(request.Question[0].Qtype == mdns.TypeAXFR || request.Question[0].Qtype == mdns.TypeIXFR) {
		a.serveZoneTransfer(ctx, w, request)
		return
	}
	var response *mdns.Msg
	if request != nil && request.Opcode == mdns.OpcodeNotify {
		response = a.serveNotify(ctx, w, request)
	} else if request != nil && request.Opcode == mdns.OpcodeUpdate {
		signature := request.IsTsig()
		sig0Signer, hasSIG0 := SIG0RequestSigner(request)
		hasSIGRecord := hasSIGResourceRecord(request)
		switch {
		case a != nil && a.updateRateLimiter != nil && !a.updateRateLimiter(dnsPeerIP(w.RemoteAddr()), updateZoneName(request)):
			response = rcodeResponse(request, mdns.RcodeRefused, false)
		case signature != nil && hasSIGRecord:
			auditUpdateAuthFailure(a, w, request, "conflicting_signatures")
			response = rcodeResponse(request, mdns.RcodeNotAuth, false)
		case signature == nil && hasSIGRecord && !hasSIG0:
			auditUpdateAuthFailure(a, w, request, "invalid_sig0")
			response = rcodeResponse(request, mdns.RcodeNotAuth, false)
		case signature != nil && w.TsigStatus() != nil:
			auditUpdateAuthFailure(a, w, request, "invalid_tsig")
			response = rcodeResponse(request, mdns.RcodeNotAuth, false)
		case signature == nil && !hasSIG0:
			auditUpdateAuthFailure(a, w, request, "missing_tsig")
			response = rcodeResponse(request, mdns.RcodeNotAuth, false)
		case signature == nil && hasSIG0 && w.TsigStatus() != nil:
			auditUpdateAuthFailure(a, w, request, "invalid_sig0")
			response = rcodeResponse(request, mdns.RcodeNotAuth, false)
		case a == nil || a.updateHandler == nil && a.sig0UpdateHandler == nil:
			response = rcodeResponse(request, mdns.RcodeRefused, false)
		case signature == nil && hasSIG0 && w.TsigStatus() == nil:
			if a.sig0UpdateHandler != nil {
				response = a.sig0UpdateHandler(ctx, sig0Signer, dnsPeerIP(w.RemoteAddr()), request, requestWire)
			} else {
				response = a.updateHandler(ctx, sig0Signer, dnsPeerIP(w.RemoteAddr()), request)
			}
		default:
			response = a.updateHandler(ctx, mdns.CanonicalName(signature.Hdr.Name), dnsPeerIP(w.RemoteAddr()), request)
		}
	} else {
		response = a.Answer(ctx, request)
		var recursiveResolver func(context.Context, *mdns.Msg) *mdns.Msg
		var recursiveCacheAllowed func(*mdns.Msg) bool
		var recursionACL *RecursionACL
		var recursiveCache *recursiveResponseCache
		if a != nil {
			a.recursionPolicyMu.RLock()
			recursiveResolver, recursionACL, recursiveCache = a.recursiveResolver, a.recursionACL, a.recursiveCache
			recursiveCacheAllowed = a.recursiveCacheAllowed
			a.recursionPolicyMu.RUnlock()
		}
		if response != nil && response.Rcode == mdns.RcodeRefused && recursiveResolver != nil {
			clientIP, err := netip.ParseAddr(dnsPeerIP(w.RemoteAddr()))
			if err == nil && recursionACL.Allows(clientIP) {
				recursiveContext := withRecursiveClientAddress(ctx, clientIP)
				if credentialID != "" {
					recursiveContext = withRecursiveClientCredential(recursiveContext, credentialID)
				}
				response = recursiveCache.resolve(recursiveContext, request, recursiveResolver, recursiveCacheAllowed)
				if response == nil {
					response = rcodeResponse(request, mdns.RcodeServerFailure, false)
				} else {
					response.Authoritative = false
					response.RecursionAvailable = true
				}
			}
		}
	}
	if response == nil {
		response = new(mdns.Msg)
		response.SetRcode(request, mdns.RcodeServerFailure)
	}
	if request != nil && request.Opcode == mdns.OpcodeQuery {
		response = a.applyDNSCookie(request, response, w.RemoteAddr())
	}
	writeDNSResponse(w, request, response)
	if request != nil && request.Opcode == mdns.OpcodeQuery && !isDNSZoneTransferMessage(request) && a != nil {
		a.reportDnstap(request, response, w.RemoteAddr(), w.LocalAddr(), queryDnstapProtocol(w), time.Since(started))
	}
	if request != nil && request.Opcode == mdns.OpcodeQuery && len(request.Question) == 1 && a != nil && a.queryAudit != nil {
		question := request.Question[0]
		rcode := mdns.RcodeToString[response.Rcode]
		if rcode == "" {
			rcode = fmt.Sprintf("RCODE%d", response.Rcode)
		}
		clientIP := anonymizeQueryClientIP(dnsPeerIP(w.RemoteAddr()))
		if clientIP != "" {
			a.queryAudit(ctx, QueryAuditEvent{
				OrgID: queryState.orgID, ZoneID: queryState.zoneID, ClientIP: clientIP,
				Transport: queryAuditTransport(w), QName: mdns.CanonicalName(question.Name),
				QType: mdns.TypeToString[question.Qtype], QClass: mdns.ClassToString[question.Qclass],
				RCode: rcode, AnswerCount: len(response.Answer), Answer: queryAuditAnswers(response.Answer),
				LatencyUS: time.Since(started).Microseconds(),
			})
		}
	}
}

func isDNSZoneTransferMessage(request *mdns.Msg) bool {
	if request == nil {
		return false
	}
	for _, question := range request.Question {
		if question.Qtype == mdns.TypeAXFR || question.Qtype == mdns.TypeIXFR {
			return true
		}
	}
	return false
}

func queryDnstapProtocol(writer mdns.ResponseWriter) dnstapwire.SocketProtocol {
	if writer == nil {
		return 0
	}
	transport := queryAuditTransport(writer)
	switch transport {
	case "dot":
		return dnstapwire.SocketProtocol_DOT
	case "doh":
		return dnstapwire.SocketProtocol_DOH
	case "doq":
		return 0
	}
	if writer.LocalAddr() != nil && strings.EqualFold(writer.LocalAddr().Network(), "tcp") {
		return dnstapwire.SocketProtocol_TCP
	}
	return dnstapwire.SocketProtocol_UDP
}

func queryAuditTransport(writer mdns.ResponseWriter) string {
	if writer == nil || writer.LocalAddr() == nil {
		return "do53"
	}
	if marker, ok := writer.(interface{ DNSAuditTransport() string }); ok {
		if transport := marker.DNSAuditTransport(); transport != "" {
			return transport
		}
	}
	if remote := writer.RemoteAddr(); remote != nil {
		if marker, ok := remote.(interface{ DNSAuditTransport() string }); ok {
			if transport := marker.DNSAuditTransport(); transport != "" {
				return transport
			}
		}
	}
	switch strings.ToLower(writer.LocalAddr().Network()) {
	case "tcp-tls", "tls":
		return "dot"
	case "quic":
		return "doq"
	case "https":
		return "doh"
	default:
		return "do53"
	}
}

func anonymizeQueryClientIP(value string) string {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return ""
	}
	if address.Is4In6() {
		address = address.Unmap()
	}
	bits := 56
	if address.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(address, bits).Masked().String()
}

func hasSIGResourceRecord(request *mdns.Msg) bool {
	if request == nil {
		return false
	}
	for _, record := range request.Extra {
		if record != nil && record.Header().Rrtype == mdns.TypeSIG {
			return true
		}
	}
	return false
}

func writeDNSResponse(writer mdns.ResponseWriter, request, response *mdns.Msg) {
	if request != nil && request.Opcode == mdns.OpcodeUpdate {
		response.Question = nil
		response.Answer = nil
		response.Ns = nil
		response.Extra = nil
		if requestOPT := request.IsEdns0(); requestOPT != nil {
			response.SetEdns0(maxDNSUDPPayloadSize, requestOPT.Do())
		}
	}
	truncateUDPResponse(writer, request, response)
	if request != nil && response.IsTsig() == nil && writer.TsigStatus() == nil {
		if signature := request.IsTsig(); signature != nil {
			response.SetTsig(signature.Hdr.Name, signature.Algorithm, signature.Fudge, time.Now().Unix())
		}
	}
	_ = writer.WriteMsg(response)
}

func truncateUDPResponse(writer mdns.ResponseWriter, request, response *mdns.Msg) {
	if writer == nil || request == nil || response == nil {
		return
	}
	local := writer.LocalAddr()
	if local == nil || !strings.HasPrefix(local.Network(), "udp") {
		return
	}
	existingTSIG := response.IsTsig()
	if existingTSIG != nil {
		response.Extra = response.Extra[:len(response.Extra)-1]
	}
	limit := mdns.MinMsgSize
	if option := request.IsEdns0(); option != nil {
		limit = int(option.UDPSize())
		if limit < mdns.MinMsgSize {
			limit = mdns.MinMsgSize
		}
		if limit > maxDNSUDPPayloadSize {
			limit = maxDNSUDPPayloadSize
		}
	}
	signature := existingTSIG
	if signature == nil && request.IsTsig() != nil && writer.TsigStatus() == nil {
		signature = request.IsTsig()
	}
	for dnsResponseSize(response, signature) > limit {
		if !dropLastDNSRRset(response) {
			break
		}
		response.Truncated = true
	}
	if existingTSIG != nil {
		response.Extra = append(response.Extra, existingTSIG)
	}
}

func dnsResponseSize(response *mdns.Msg, signature *mdns.TSIG) int {
	if signature != nil {
		return signedDNSResponseSize(response, signature)
	}
	wire, err := response.Pack()
	if err != nil {
		return mdns.MaxMsgSize + 1
	}
	return len(wire)
}

func signedDNSResponseSize(response *mdns.Msg, signature *mdns.TSIG) int {
	candidate := response.Copy()
	ts := candidate.IsTsig()
	if ts == nil {
		candidate.SetTsig(signature.Hdr.Name, signature.Algorithm, signature.Fudge, time.Now().Unix())
		ts = candidate.IsTsig()
	}
	macSize := dnsTSIGMACSize(signature.Algorithm)
	ts.MACSize = uint16(macSize)
	ts.MAC = strings.Repeat("0", macSize*2)
	wire, err := candidate.Pack()
	if err != nil {
		return mdns.MaxMsgSize + 1
	}
	return len(wire)
}

func dnsTSIGMACSize(algorithm string) int {
	switch strings.ToLower(mdns.CanonicalName(algorithm)) {
	case mdns.HmacMD5:
		return 16
	case mdns.HmacSHA1:
		return 20
	case mdns.HmacSHA224:
		return 28
	case mdns.HmacSHA256:
		return 32
	case mdns.HmacSHA384:
		return 48
	case mdns.HmacSHA512:
		return 64
	default:
		return maxDNSUDPPayloadSize
	}
}

func dropLastDNSRRset(message *mdns.Msg) bool {
	sections := []*[]mdns.RR{&message.Extra, &message.Ns, &message.Answer}
	for _, section := range sections {
		target := -1
		for index := len(*section) - 1; index >= 0; index-- {
			if (*section)[index].Header().Rrtype != mdns.TypeOPT {
				target = index
				break
			}
		}
		if target < 0 {
			continue
		}
		record := (*section)[target]
		owner := mdns.CanonicalName(record.Header().Name)
		typeCode := record.Header().Rrtype
		if signature, ok := record.(*mdns.RRSIG); ok {
			typeCode = signature.TypeCovered
		}
		kept := (*section)[:0]
		for _, candidate := range *section {
			if candidate.Header().Rrtype == mdns.TypeOPT || !strings.EqualFold(mdns.CanonicalName(candidate.Header().Name), owner) {
				kept = append(kept, candidate)
				continue
			}
			if candidate.Header().Rrtype == typeCode {
				continue
			}
			if signature, ok := candidate.(*mdns.RRSIG); ok && signature.TypeCovered == typeCode {
				continue
			}
			kept = append(kept, candidate)
		}
		*section = kept
		return true
	}
	return false
}

func (a *Authoritative) serveNotify(ctx context.Context, writer mdns.ResponseWriter, request *mdns.Msg) *mdns.Msg {
	signature := request.IsTsig()
	switch {
	case signature == nil || writer.TsigStatus() != nil:
		return rcodeResponse(request, mdns.RcodeNotAuth, false)
	case len(request.Question) != 1 || request.Question[0].Qtype != mdns.TypeSOA || request.Question[0].Qclass != mdns.ClassINET:
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	case a == nil || a.notifyHandler == nil:
		return rcodeResponse(request, mdns.RcodeRefused, false)
	}
	accepted, err := a.notifyHandler(ctx, mdns.CanonicalName(signature.Hdr.Name), mdns.CanonicalName(request.Question[0].Name))
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, false)
	}
	if !accepted {
		return rcodeResponse(request, mdns.RcodeRefused, false)
	}
	response := rcodeResponse(request, mdns.RcodeSuccess, true)
	response.Authoritative = true
	return response
}

func (a *Authoritative) serveZoneTransfer(ctx context.Context, writer mdns.ResponseWriter, request *mdns.Msg) {
	if a != nil {
		a.recordQuery(time.Now().UTC())
	}
	question := request.Question[0]
	zoneName := mdns.CanonicalName(question.Name)
	keyName := ""
	if signature := request.IsTsig(); signature != nil {
		keyName = mdns.CanonicalName(signature.Hdr.Name)
	}
	outcome := "denied"
	defer func() {
		if a != nil && a.zoneTransferAudit != nil {
			a.zoneTransferAudit(dnsPeerIP(writer.RemoteAddr()), keyName, zoneName, outcome)
		}
	}()
	if question.Qclass != mdns.ClassINET {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeFormatError, false))
		return
	}
	local := writer.LocalAddr()
	if local == nil || !strings.HasPrefix(strings.ToLower(local.Network()), "tcp") {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeRefused, false))
		return
	}
	signature := request.IsTsig()
	if signature != nil && writer.TsigStatus() != nil {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeNotAuth, false))
		return
	}
	if signature == nil && (a == nil || a.zoneTransferPeerAuthorizer == nil) {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeNotAuth, false))
		return
	}
	zoneName, err := canonicalName(question.Name)
	if err != nil || a == nil || a.source == nil || a.zoneTransferAuthorizer == nil && a.zoneTransferPeerAuthorizer == nil {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeRefused, false))
		return
	}
	zone, found, err := a.source.AuthoritativeZone(ctx, zoneName)
	if err != nil {
		outcome = "failed"
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, false))
		return
	}
	canonicalZone, zoneErr := canonicalName(zone.Name)
	if !found || zoneErr != nil || canonicalZone != zoneName || zone.Kind != "primary" {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeRefused, false))
		return
	}
	var authorized bool
	if a.zoneTransferPeerAuthorizer != nil {
		authorized, err = a.zoneTransferPeerAuthorizer(ctx, keyName, zoneName, dnsPeerIP(writer.RemoteAddr()))
	} else {
		authorized, err = a.zoneTransferAuthorizer(ctx, keyName, zoneName)
	}
	if err != nil {
		outcome = "failed"
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, false))
		return
	}
	if !authorized {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeRefused, false))
		return
	}
	requestedSerial := uint32(0)
	ixfr := question.Qtype == mdns.TypeIXFR
	if ixfr {
		if len(request.Ns) != 1 {
			writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeFormatError, false))
			return
		}
		requestedSOA, ok := request.Ns[0].(*mdns.SOA)
		if !ok || mdns.CanonicalName(requestedSOA.Hdr.Name) != zoneName || requestedSOA.Hdr.Class != mdns.ClassINET {
			writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeFormatError, false))
			return
		}
		requestedSerial = requestedSOA.Serial
	}
	var stored []Record
	var historyContent string
	var historyFound bool
	if snapshotSource, ok := a.source.(ZoneTransferSnapshotSource); ok {
		zone, stored, historyContent, historyFound, err = snapshotSource.ZoneTransferSnapshot(ctx, zone.ID, requestedSerial, ixfr)
		if err != nil {
			outcome = "failed"
			writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, false))
			return
		}
		if zone.ID == 0 || zone.Kind != "primary" || mdns.CanonicalName(zone.Name) != zoneName {
			writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeRefused, false))
			return
		}
	} else {
		stored, err = a.source.ZoneRecords(ctx, zone.ID)
		if err != nil {
			outcome = "failed"
			writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, false))
			return
		}
	}
	parsed, err := usableRecords(stored, zoneName)
	if err != nil {
		outcome = "failed"
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, true))
		return
	}
	soa, err := zoneSOA(zone)
	if err != nil {
		outcome = "failed"
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, true))
		return
	}
	soaRR := mdns.RR(soa)
	if ixfr {
		if requestedSerial == zone.Serial {
			if err := writeZoneTransferRecords(writer, request, []mdns.RR{soaRR}); err != nil {
				outcome = "failed"
				return
			}
			outcome = "completed"
			return
		}
		if historyFound {
			oldSOA, oldRecords, parseErr := parseZoneTransferSnapshot(historyContent, zone.Name)
			if parseErr == nil && oldSOA.Serial == requestedSerial && serialNumberGreater(zone.Serial, requestedSerial) {
				changes, deltaErr := zoneIXFRRecords(soa, oldSOA, oldRecords, parsed)
				if deltaErr == nil {
					if err := writeZoneTransferRecords(writer, request, changes); err == nil {
						outcome = "completed"
						return
					} else {
						outcome = "failed"
						return
					}
				}
			}
		}
	}
	records := make([]mdns.RR, 0, len(parsed)+2)
	records = append(records, soaRR)
	for _, record := range parsed {
		if record.rr.Header().Rrtype == mdns.TypeSOA && mdns.CanonicalName(record.rr.Header().Name) == zoneName {
			continue
		}
		records = append(records, mdns.Copy(record.rr))
	}
	records = append(records, mdns.Copy(soaRR))
	if err := writeZoneTransferRecords(writer, request, records); err != nil {
		outcome = "failed"
		return
	}
	outcome = "completed"
}

func writeZoneTransferRecords(writer mdns.ResponseWriter, request *mdns.Msg, records []mdns.RR) error {
	envelopes, err := zoneTransferEnvelopes(records)
	if err != nil {
		writeZoneTransferResponse(writer, request, rcodeResponse(request, mdns.RcodeServerFailure, true))
		return err
	}
	return (&mdns.Transfer{}).Out(writer, request, envelopes)
}

func parseZoneTransferSnapshot(content, zoneName string) (*mdns.SOA, []mdns.RR, error) {
	parser := mdns.NewZoneParser(strings.NewReader(content), zoneName, "")
	parser.SetIncludeAllowed(false)
	var soa *mdns.SOA
	var records []mdns.RR
	for record, ok := parser.Next(); ok; record, ok = parser.Next() {
		if record == nil || record.Header().Class != mdns.ClassINET ||
			!mdns.IsSubDomain(zoneName, mdns.CanonicalName(record.Header().Name)) {
			return nil, nil, errors.New("dns: historical zone snapshot contains an out-of-zone record")
		}
		if currentSOA, ok := record.(*mdns.SOA); ok {
			if soa != nil || mdns.CanonicalName(currentSOA.Hdr.Name) != mdns.CanonicalName(zoneName) {
				return nil, nil, errors.New("dns: historical zone snapshot has invalid SOA records")
			}
			soa = mdns.Copy(currentSOA).(*mdns.SOA)
			continue
		}
		records = append(records, mdns.Copy(record))
	}
	if parser.Err() != nil || soa == nil {
		return nil, nil, errors.New("dns: historical zone snapshot cannot be parsed")
	}
	return soa, records, nil
}

func zoneIXFRRecords(currentSOA, oldSOA *mdns.SOA, oldRecords []mdns.RR, currentRecords []storedRR) ([]mdns.RR, error) {
	oldSet, err := zoneRecordSet(oldRecords, oldSOA.Hdr.Name)
	if err != nil {
		return nil, err
	}
	currentSet := make(map[string]mdns.RR, len(currentRecords))
	for _, record := range currentRecords {
		if record.rr.Header().Rrtype == mdns.TypeSOA && mdns.CanonicalName(record.rr.Header().Name) == mdns.CanonicalName(currentSOA.Hdr.Name) {
			continue
		}
		key, err := zoneRecordKey(record.rr)
		if err != nil {
			return nil, err
		}
		currentSet[key] = mdns.Copy(record.rr)
	}
	var deletedKeys, addedKeys []string
	for key := range oldSet {
		if _, exists := currentSet[key]; !exists {
			deletedKeys = append(deletedKeys, key)
		}
	}
	for key := range currentSet {
		if _, exists := oldSet[key]; !exists {
			addedKeys = append(addedKeys, key)
		}
	}
	sort.Strings(deletedKeys)
	sort.Strings(addedKeys)
	changes := make([]mdns.RR, 0, len(deletedKeys)+len(addedKeys)+3)
	changes = append(changes, mdns.Copy(currentSOA), mdns.Copy(oldSOA))
	for _, key := range deletedKeys {
		changes = append(changes, oldSet[key])
	}
	changes = append(changes, mdns.Copy(currentSOA))
	for _, key := range addedKeys {
		changes = append(changes, currentSet[key])
	}
	changes = append(changes, mdns.Copy(currentSOA))
	return changes, nil
}

func zoneRecordSet(records []mdns.RR, zoneName string) (map[string]mdns.RR, error) {
	set := make(map[string]mdns.RR, len(records))
	for _, record := range records {
		if record == nil || record.Header().Rrtype == mdns.TypeSOA && mdns.CanonicalName(record.Header().Name) == mdns.CanonicalName(zoneName) {
			continue
		}
		key, err := zoneRecordKey(record)
		if err != nil {
			return nil, err
		}
		set[key] = mdns.Copy(record)
	}
	return set, nil
}

func zoneRecordKey(record mdns.RR) (string, error) {
	if record == nil {
		return "", errors.New("dns: zone record is nil")
	}
	copy := mdns.Copy(record)
	copy.Header().Name = mdns.CanonicalName(copy.Header().Name)
	return copy.String(), nil
}

func writeZoneTransferResponse(writer mdns.ResponseWriter, request, response *mdns.Msg) {
	if request != nil && response != nil && response.IsTsig() == nil && writer.TsigStatus() == nil {
		if signature := request.IsTsig(); signature != nil {
			response.SetTsig(signature.Hdr.Name, signature.Algorithm, signature.Fudge, time.Now().Unix())
		}
	}
	_ = writer.WriteMsg(response)
}

func zoneTransferEnvelopes(records []mdns.RR) (chan *mdns.Envelope, error) {
	const maxTransferMessageSize = 60 * 1024
	const maxSingleRecordSize = mdns.MaxMsgSize - 1024
	envelopes := make([]*mdns.Envelope, 0, 1)
	current := make([]mdns.RR, 0)
	currentSize := 0
	for _, record := range records {
		wire := make([]byte, mdns.MaxMsgSize)
		size, err := mdns.PackRR(record, wire, 0, nil, false)
		if err != nil {
			return nil, err
		}
		if size > maxSingleRecordSize {
			return nil, errors.New("dns: zone transfer contains an oversized record")
		}
		if len(current) > 0 && currentSize+size > maxTransferMessageSize {
			envelopes = append(envelopes, &mdns.Envelope{RR: current})
			current = make([]mdns.RR, 0)
			currentSize = 0
		}
		current = append(current, record)
		currentSize += size
	}
	if len(current) > 0 {
		envelopes = append(envelopes, &mdns.Envelope{RR: current})
	}
	channel := make(chan *mdns.Envelope, len(envelopes))
	for _, envelope := range envelopes {
		channel <- envelope
	}
	close(channel)
	return channel, nil
}

func auditUpdateAuthFailure(authoritative *Authoritative, writer mdns.ResponseWriter, request *mdns.Msg, reason string) {
	if authoritative == nil || authoritative.updateAuthFailure == nil {
		return
	}
	zoneName := ""
	if request != nil && len(request.Question) > 0 {
		zoneName = mdns.CanonicalName(request.Question[0].Name)
	}
	authoritative.updateAuthFailure(dnsPeerIP(writer.RemoteAddr()), zoneName, reason)
}

func updateZoneName(request *mdns.Msg) string {
	if request == nil || len(request.Question) == 0 {
		return "."
	}
	return mdns.CanonicalName(request.Question[0].Name)
}

func requestID(request *mdns.Msg) uint16 {
	if request == nil {
		return 0
	}
	return request.Id
}

func dnsPeerIP(address net.Addr) string {
	if address == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return ""
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return ip.Unmap().String()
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
	if state, ok := ctx.Value(queryAuditStateKey{}).(*queryAuditState); ok {
		state.orgID, state.zoneID = zone.OrgID, zone.ID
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
	if zone.Kind == "secondary" {
		// A secondary serves the master's DNSSEC material verbatim; it never
		// attempts to sign transferred data with local zone keys.
		for _, record := range parsed {
			if record.rr.Header().Rrtype == mdns.TypeNSEC3 {
				zone.NSEC3 = true
				break
			}
		}
		zone.DNSSECEnabled = false
	}
	if question.Qtype == mdns.TypeSOA && qname == zoneName {
		soa, err := zoneSOA(zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		answer.Answer = append(answer.Answer, soa)
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if question.Qtype == mdns.TypeDNSKEY && qname == zoneName && zone.DNSSECEnabled {
		keys, err := a.dnssecKeys(ctx, zone)
		if err != nil || len(keys) == 0 {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		for _, key := range keys {
			if key.Public != nil {
				answer.Answer = append(answer.Answer, mdns.Copy(key.Public))
			}
		}
		if len(answer.Answer) == 0 {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if zone.DNSSECEnabled && qname == zoneName &&
		(question.Qtype == mdns.TypeCDS || question.Qtype == mdns.TypeCDNSKEY) {
		keys, err := a.dnssecKeys(ctx, zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		answer.Answer = dnssecDelegationRecords(keys, zone, question.Qtype)
		if len(answer.Answer) == 0 {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if zone.DNSSECEnabled && zone.NSEC3 && qname == zoneName && question.Qtype == mdns.TypeNSEC3PARAM {
		answer.Answer = append(answer.Answer, nsec3Parameters(zone))
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if zone.DNSSECEnabled && !zone.NSEC3 && question.Qtype == mdns.TypeNSEC {
		chain, _, err := nsecChain(parsed, zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		for _, rr := range chain {
			if strings.EqualFold(rr.Hdr.Name, qname) {
				answer.Answer = append(answer.Answer, mdns.Copy(rr))
				return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
			}
		}
		answer.Rcode = mdns.RcodeNameError
		if addNegativeSOA(answer, zone) != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		if requestHasDNSSECOption(request) {
			if err := appendDNSSECDenialProofs(answer, parsed, zone, qname, question.Qtype, mdns.RcodeNameError); err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if zone.DNSSECEnabled && zone.NSEC3 && question.Qtype == mdns.TypeNSEC3 {
		chain, _, err := nsec3Chain(parsed, zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		for _, rr := range chain {
			if strings.EqualFold(rr.Hdr.Name, qname) {
				answer.Answer = append(answer.Answer, mdns.Copy(rr))
				break
			}
		}
		if len(answer.Answer) == 0 {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if question.Qtype == mdns.TypeRRSIG && zone.DNSSECEnabled {
		return a.answerRRSIGQuery(ctx, request, answer, zone, qname, zoneName, parsed)
	}
	selected, exists := selectAnswer(parsed, qname, zoneName, question.Qtype)
	if !exists {
		answer.Rcode = mdns.RcodeNameError
		if addNegativeSOA(answer, zone) != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		if zone.Kind == "secondary" && requestHasDNSSECOption(request) {
			if err := appendSecondaryDenialProofs(answer, parsed, zone, qname, question.Qtype, mdns.RcodeNameError); err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
		} else if zone.DNSSECEnabled && requestHasDNSSECOption(request) {
			if err := appendDNSSECDenialProofs(answer, parsed, zone, qname, question.Qtype, mdns.RcodeNameError); err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}

	if question.Qtype == mdns.TypeANY {
		hinfo, err := minimalANY(qname, zone.DefaultTTL)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		answer.Answer = append(answer.Answer, hinfo)
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	if len(selected) == 0 {
		if addNegativeSOA(answer, zone) != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		if zone.Kind == "secondary" && requestHasDNSSECOption(request) {
			if err := appendSecondaryDenialProofs(answer, parsed, zone, qname, question.Qtype, mdns.RcodeSuccess); err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
		} else if zone.DNSSECEnabled && requestHasDNSSECOption(request) {
			if err := appendDNSSECDenialProofs(answer, parsed, zone, qname, question.Qtype, mdns.RcodeSuccess); err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, nil, parsed)
	}
	for _, rr := range selected {
		copy := mdns.Copy(rr)
		copy.Header().Name = qname
		answer.Answer = append(answer.Answer, copy)
	}
	if zone.Kind == "secondary" && requestHasDNSSECOption(request) && len(selected) > 0 &&
		strings.HasPrefix(selected[0].Header().Name, "*.") && !strings.EqualFold(selected[0].Header().Name, qname) {
		if err := appendSecondaryWildcardProof(answer, parsed, zone, qname, selected[0].Header().Name); err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
	} else if zone.DNSSECEnabled && requestHasDNSSECOption(request) &&
		len(selected) > 0 && strings.HasPrefix(selected[0].Header().Name, "*.") && !strings.EqualFold(selected[0].Header().Name, qname) {
		if zone.NSEC3 {
			proofs, err := nsec3WildcardProofs(parsed, zone, qname, selected[0].Header().Name)
			if err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
			for _, proof := range proofs {
				answer.Ns = append(answer.Ns, mdns.Copy(proof))
			}
		} else {
			proof, err := nsecWildcardProof(parsed, zone, qname, selected[0].Header().Name)
			if err != nil {
				return rcodeResponse(request, mdns.RcodeServerFailure, true)
			}
			answer.Ns = append(answer.Ns, mdns.Copy(proof))
		}
	}
	return a.finishDNSSECWithRecords(ctx, request, answer, zone, question.Qtype, selected, parsed)
}

func (a *Authoritative) finishDNSSECWithRecords(ctx context.Context, request, answer *mdns.Msg, zone Zone, qtype uint16, signFrom []mdns.RR, records []storedRR) *mdns.Msg {
	if zone.Kind != "secondary" {
		return a.finishDNSSEC(ctx, request, answer, zone, qtype, signFrom)
	}
	if requestHasDNSSECOption(request) || qtype == mdns.TypeDNSKEY || qtype == mdns.TypeRRSIG {
		appendTransferredSignatures(answer, records, signFrom)
	}
	return answer
}

func appendTransferredSignatures(answer *mdns.Msg, records []storedRR, signFrom []mdns.RR) {
	appendSection := func(section, sourceSection []mdns.RR) []mdns.RR {
		present := make(map[string]struct{}, len(section))
		for _, rr := range section {
			if signature, ok := rr.(*mdns.RRSIG); ok {
				present[signature.String()] = struct{}{}
			}
		}
		var signatures []mdns.RR
		for index, rr := range section {
			if rr.Header().Rrtype == mdns.TypeRRSIG {
				continue
			}
			sourceName := rr.Header().Name
			if len(sourceSection) == len(section) {
				sourceName = sourceSection[index].Header().Name
			}
			for _, stored := range records {
				signature, ok := stored.rr.(*mdns.RRSIG)
				if !ok || signature.TypeCovered != rr.Header().Rrtype || !strings.EqualFold(stored.name, sourceName) {
					continue
				}
				copy := mdns.Copy(signature)
				copy.Header().Name = rr.Header().Name
				if _, exists := present[copy.String()]; !exists {
					present[copy.String()] = struct{}{}
					signatures = append(signatures, copy)
				}
			}
		}
		return append(section, signatures...)
	}
	answer.Answer = appendSection(answer.Answer, signFrom)
	answer.Ns = appendSection(answer.Ns, nil)
}

func appendSecondaryDenialProofs(answer *mdns.Msg, records []storedRR, zone Zone, qname string, qtype uint16, rcode int) error {
	zoneName, err := canonicalName(zone.Name)
	if err != nil {
		return err
	}
	var typeBitmaps map[string][]uint16
	if zone.NSEC3 {
		_, typeBitmaps, err = nsec3Chain(records, zone)
	} else {
		_, typeBitmaps, err = nsecChain(records, zone)
	}
	if err != nil {
		return err
	}
	var proofs []mdns.RR
	appendExact := func(name string) error {
		for _, record := range records {
			if zone.NSEC3 {
				if proof, ok := record.rr.(*mdns.NSEC3); ok && proof.Match(name) {
					proofs = append(proofs, mdns.Copy(proof))
					return nil
				}
			} else if proof, ok := record.rr.(*mdns.NSEC); ok && strings.EqualFold(proof.Hdr.Name, name) {
				proofs = append(proofs, mdns.Copy(proof))
				return nil
			}
		}
		return fmt.Errorf("dns: transferred denial chain lacks exact proof for %q", name)
	}
	appendCover := func(name string) error {
		for _, record := range records {
			if zone.NSEC3 {
				if proof, ok := record.rr.(*mdns.NSEC3); ok && !proof.Match(name) && proof.Cover(name) {
					proofs = append(proofs, mdns.Copy(proof))
					return nil
				}
			} else if proof, ok := record.rr.(*mdns.NSEC); ok && !strings.EqualFold(proof.Hdr.Name, name) && nsecCovers(proof.Hdr.Name, proof.NextDomain, name) {
				proofs = append(proofs, mdns.Copy(proof))
				return nil
			}
		}
		return fmt.Errorf("dns: transferred denial chain lacks covering proof for %q", name)
	}
	bitmapDenies := func(name string) bool {
		for _, rrType := range typeBitmaps[name] {
			if rrType == qtype || rrType == mdns.TypeCNAME && qtype != mdns.TypeCNAME {
				return false
			}
		}
		return true
	}
	if rcode == mdns.RcodeNameError {
		var closest string
		if zone.NSEC3 {
			closest = nsec3ClosestEncloser(qname, zoneName, typeBitmaps)
			if err := appendExact(closest); err != nil {
				return err
			}
		} else {
			closest = nsecClosestEncloser(qname, zoneName, typeBitmaps)
		}
		nextCloser, err := nsec3NextCloser(qname, closest)
		if err != nil {
			return err
		}
		if err := appendCover(nextCloser); err != nil {
			return err
		}
		if err := appendCover(nsec3WildcardName(closest)); err != nil {
			return err
		}
	} else if _, exists := typeBitmaps[qname]; exists {
		if !bitmapDenies(qname) {
			return errors.New("dns: NODATA conflicts with an existing record type")
		}
		if err := appendExact(qname); err != nil {
			return err
		}
	} else {
		closest := nsecClosestEncloser(qname, zoneName, typeBitmaps)
		wildcard := nsec3WildcardName(closest)
		if _, exists := typeBitmaps[wildcard]; !exists || !bitmapDenies(wildcard) {
			return errors.New("dns: wildcard NODATA has no valid wildcard owner")
		}
		if err := appendExact(wildcard); err != nil {
			return err
		}
		nextCloser, err := nsec3NextCloser(qname, closest)
		if err != nil {
			return err
		}
		if err := appendCover(nextCloser); err != nil {
			return err
		}
	}
	answer.Ns = append(answer.Ns, proofs...)
	return nil
}

func appendSecondaryWildcardProof(answer *mdns.Msg, records []storedRR, zone Zone, qname, wildcard string) error {
	closest := strings.TrimPrefix(strings.ToLower(wildcard), "*.")
	if closest == "" {
		closest = "."
	}
	nextCloser, err := nsec3NextCloser(qname, closest)
	if err != nil {
		return err
	}
	for _, record := range records {
		if zone.NSEC3 {
			if proof, ok := record.rr.(*mdns.NSEC3); ok && !proof.Match(nextCloser) && proof.Cover(nextCloser) {
				answer.Ns = append(answer.Ns, mdns.Copy(proof))
				return nil
			}
		} else if proof, ok := record.rr.(*mdns.NSEC); ok && !strings.EqualFold(proof.Hdr.Name, nextCloser) && nsecCovers(proof.Hdr.Name, proof.NextDomain, nextCloser) {
			answer.Ns = append(answer.Ns, mdns.Copy(proof))
			return nil
		}
	}
	return fmt.Errorf("dns: transferred denial chain lacks wildcard proof for %q", nextCloser)
}

func (a *Authoritative) answerRRSIGQuery(ctx context.Context, request, answer *mdns.Msg, zone Zone, qname, zoneName string, records []storedRR) *mdns.Msg {
	selected, exists := selectAnswer(records, qname, zoneName, mdns.TypeANY)
	if !exists {
		answer.Rcode = mdns.RcodeNameError
		if err := addNegativeSOA(answer, zone); err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		if err := appendDNSSECDenialProofs(answer, records, zone, qname, mdns.TypeRRSIG, mdns.RcodeNameError); err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, mdns.TypeRRSIG, nil, records)
	}
	if len(selected) == 0 {
		if err := addNegativeSOA(answer, zone); err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		if err := appendDNSSECDenialProofs(answer, records, zone, qname, mdns.TypeRRSIG, mdns.RcodeSuccess); err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		return a.finishDNSSECWithRecords(ctx, request, answer, zone, mdns.TypeRRSIG, nil, records)
	}
	signingRecords := make([]mdns.RR, 0, len(selected)+2)
	for _, rr := range selected {
		if rr.Header().Rrtype != mdns.TypeRRSIG && rr.Header().Rrtype != mdns.TypeDNSKEY {
			signingRecords = append(signingRecords, rr)
		}
	}
	for _, rr := range signingRecords {
		copy := mdns.Copy(rr)
		copy.Header().Name = qname
		answer.Answer = append(answer.Answer, copy)
	}
	if qname == zoneName {
		soa, err := zoneSOA(zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		answer.Answer = append(answer.Answer, soa)
		keys, err := a.dnssecKeys(ctx, zone)
		if err != nil {
			return rcodeResponse(request, mdns.RcodeServerFailure, true)
		}
		for _, key := range keys {
			if key.Public != nil {
				answer.Answer = append(answer.Answer, mdns.Copy(key.Public))
			}
		}
	}
	response := a.finishDNSSECWithRecords(ctx, request, answer, zone, mdns.TypeRRSIG, signingRecords, records)
	if response.Rcode != mdns.RcodeSuccess {
		return response
	}
	signatures := make([]mdns.RR, 0, len(response.Answer))
	for _, rr := range response.Answer {
		if rr.Header().Rrtype == mdns.TypeRRSIG {
			signatures = append(signatures, rr)
		}
	}
	if len(signatures) == 0 {
		if sectionHasRRType(response.Ns, mdns.TypeNSEC3) || sectionHasRRType(response.Ns, mdns.TypeNSEC) {
			return response
		}
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	response.Answer = signatures
	return response
}

func (a *Authoritative) finishDNSSEC(ctx context.Context, request, answer *mdns.Msg, zone Zone, qtype uint16, signFrom []mdns.RR) *mdns.Msg {
	do := false
	for _, extra := range request.Extra {
		if opt, ok := extra.(*mdns.OPT); ok && opt.Do() {
			do = true
			break
		}
	}
	if !zone.DNSSECEnabled || (!do && qtype != mdns.TypeDNSKEY && qtype != mdns.TypeRRSIG) {
		return answer
	}
	hasDenialProof := false
	for _, rr := range answer.Ns {
		if rr.Header().Rrtype == mdns.TypeNSEC3 || rr.Header().Rrtype == mdns.TypeNSEC {
			hasDenialProof = true
			break
		}
	}
	if answer.Rcode != mdns.RcodeSuccess && (answer.Rcode != mdns.RcodeNameError || !hasDenialProof) {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	if len(answer.Answer) == 0 && !hasDenialProof {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	if !do && qtype != mdns.TypeRRSIG {
		return answer
	}
	if a == nil || a.dnssecKeySource == nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	keys, err := a.dnssecKeys(ctx, zone)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	answer.Answer, err = signDNSSECSection(answer.Answer, signFrom, keys, zone)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	answer.Ns, err = signDNSSECSection(answer.Ns, nil, keys, zone)
	if err != nil {
		return rcodeResponse(request, mdns.RcodeServerFailure, true)
	}
	return answer
}

func signDNSSECSection(section, signFrom []mdns.RR, keys []SigningKey, zone Zone) ([]mdns.RR, error) {
	responseGroups := make(map[string][]mdns.RR)
	signingGroups := make(map[string][]mdns.RR)
	order := make([]string, 0)
	for index, rr := range section {
		h := rr.Header()
		key := fmt.Sprintf("%s/%d/%d", strings.ToLower(h.Name), h.Rrtype, h.Class)
		if _, exists := responseGroups[key]; !exists {
			order = append(order, key)
		}
		responseGroups[key] = append(responseGroups[key], rr)
		signingRR := rr
		if len(signFrom) == len(section) {
			signingRR = signFrom[index]
		}
		signingGroups[key] = append(signingGroups[key], signingRR)
	}
	signatures := make([]mdns.RR, 0, len(order))
	for _, group := range order {
		responseSet := responseGroups[group]
		set := signingGroups[group]
		typ := responseSet[0].Header().Rrtype
		role := "zsk"
		if typ == mdns.TypeDNSKEY {
			role = "ksk"
		}
		signed := false
		for _, key := range keys {
			if key.Public == nil || key.Private == nil || (key.Role != role && key.Role != "csk") {
				continue
			}
			signature := &mdns.RRSIG{Hdr: mdns.RR_Header{Name: set[0].Header().Name, Rrtype: mdns.TypeRRSIG, Class: set[0].Header().Class, Ttl: set[0].Header().Ttl}, TypeCovered: typ, Algorithm: key.Public.Algorithm, Labels: uint8(len(mdns.SplitDomainName(set[0].Header().Name))), OrigTtl: set[0].Header().Ttl, Expiration: uint32(time.Now().UTC().Add(DNSSECSignatureValidity).Unix()), Inception: uint32(time.Now().UTC().Add(-5 * time.Minute).Unix()), KeyTag: key.Public.KeyTag(), SignerName: zone.Name}
			if err := signature.Sign(key.Private, set); err != nil {
				return nil, err
			}
			signature.Hdr.Name = responseSet[0].Header().Name
			signatures = append(signatures, signature)
			signed = true
		}
		if !signed {
			return nil, fmt.Errorf("dns: no active signing key for RR type %d", typ)
		}
	}
	return append(section, signatures...), nil
}

func (a *Authoritative) dnssecKeys(ctx context.Context, zone Zone) ([]SigningKey, error) {
	if a == nil || a.dnssecKeySource == nil {
		return nil, errors.New("dns: DNSSEC key source unavailable")
	}
	return a.dnssecKeySource(ctx, zone)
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
	if soa.Minttl < soa.Hdr.Ttl {
		soa.Hdr.Ttl = soa.Minttl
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
	soaTTL := zone.SOATTL
	if soaTTL == 0 {
		soaTTL = 3600
	}
	minimumTTL := zone.MinimumTTL
	if minimumTTL == 0 {
		minimumTTL = 3600
	}
	return &mdns.SOA{
		Hdr:     mdns.RR_Header{Name: name, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: soaTTL},
		Ns:      mname,
		Mbox:    rname,
		Serial:  zone.Serial,
		Refresh: defaultUint32(zone.Refresh, 86400),
		Retry:   defaultUint32(zone.Retry, 7200),
		Expire:  defaultUint32(zone.Expire, 3600000),
		Minttl:  minimumTTL,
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
		SELECT id, org_id, name, kind, serial, soa_mname, soa_rname, refresh, retry,
		       expire, minimum_ttl, soa_ttl, default_ttl, dnssec_enabled, nsec3, transfer_state.last_success_at,
		       (SELECT COALESCE(MAX(ttl), 0) FROM records WHERE records.zone_id = zones.id)
		FROM zones
		LEFT JOIN zone_transfer_state AS transfer_state ON transfer_state.zone_id = zones.id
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
		var serial, refresh, retry, expire, minimum, soaTTL, defaultTTL, maxRecordTTL int64
		var dnssecEnabled, nsec3Enabled int
		var lastTransfer any
		if err := rows.Scan(&zone.ID, &zone.OrgID, &zone.Name, &zone.Kind, &serial, &zone.MName, &zone.RName, &refresh, &retry, &expire, &minimum, &soaTTL, &defaultTTL, &dnssecEnabled, &nsec3Enabled, &lastTransfer, &maxRecordTTL); err != nil {
			return Zone{}, false, database.HandleQueryError(err)
		}
		zone.Serial = uint32(serial)
		zone.Refresh, zone.Retry, zone.Expire = uint32(refresh), uint32(retry), uint32(expire)
		zone.MinimumTTL, zone.SOATTL, zone.DefaultTTL = uint32(minimum), uint32(soaTTL), uint32(defaultTTL)
		zone.MaxRecordTTL = uint32(maxRecordTTL)
		zone.DNSSECEnabled = dnssecEnabled != 0
		zone.NSEC3 = nsec3Enabled != 0
		if zone.Kind == "secondary" {
			lastSuccess := database.ScanTime(lastTransfer)
			if lastSuccess.IsZero() || expire <= 0 || !time.Now().UTC().Before(lastSuccess.Add(time.Duration(expire)*time.Second)) {
				continue
			}
		}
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

func (s databaseSource) ZoneTransferSnapshot(ctx context.Context, zoneID int64, requestedSerial uint32, includeHistory bool) (Zone, []Record, string, bool, error) {
	if s.db == nil {
		return Zone{}, nil, "", false, ErrNoSource
	}
	var zone Zone
	var records []Record
	var historyContent string
	var found, historyFound bool
	options := &sql.TxOptions{ReadOnly: true}
	if s.db.Driver() == database.DriverPostgres {
		options.Isolation = sql.LevelRepeatableRead
	}
	err := database.WithTransactionOpts(ctx, s.db, options, func(tx *sql.Tx) error {
		var serial, refresh, retry, expire, minimum, soaTTL, defaultTTL int64
		err := tx.QueryRowContext(ctx, `SELECT id, name, kind, serial, soa_mname, soa_rname, refresh, retry,
			expire, minimum_ttl, soa_ttl, default_ttl FROM zones
			WHERE id = ? AND status = 'active' AND verified_at IS NOT NULL`, zoneID).Scan(
			&zone.ID, &zone.Name, &zone.Kind, &serial, &zone.MName, &zone.RName,
			&refresh, &retry, &expire, &minimum, &soaTTL, &defaultTTL)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		zone.Serial = uint32(serial)
		zone.Refresh, zone.Retry, zone.Expire = uint32(refresh), uint32(retry), uint32(expire)
		zone.MinimumTTL, zone.SOATTL, zone.DefaultTTL = uint32(minimum), uint32(soaTTL), uint32(defaultTTL)
		rows, err := tx.QueryContext(ctx, `SELECT name, type, class, ttl, rdata, healthy, disabled
			FROM records WHERE zone_id = ?`, zoneID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var record Record
			var ttl, healthy, disabled int64
			if err := rows.Scan(&record.Name, &record.Type, &record.Class, &ttl, &record.RData, &healthy, &disabled); err != nil {
				_ = rows.Close()
				return err
			}
			record.TTL, record.Healthy, record.Disabled = uint32(ttl), healthy != 0, disabled != 0
			records = append(records, record)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if includeHistory {
			err := tx.QueryRowContext(ctx, `SELECT content FROM zone_versions
				WHERE zone_id = ? AND serial = ? ORDER BY id DESC LIMIT 1`, zoneID, requestedSerial).Scan(&historyContent)
			if err == nil {
				historyFound = true
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Zone{}, nil, "", false, database.HandleQueryError(err)
	}
	if !found {
		return Zone{}, nil, "", false, nil
	}
	return zone, records, historyContent, historyFound, nil
}
