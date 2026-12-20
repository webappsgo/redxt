package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/netaddr"
)

const (
	iterativeResolutionTimeout = 30 * time.Second
	iterativeExchangeTimeout   = 2500 * time.Millisecond
	maxRecursiveDelegations    = 32
	maxRecursiveExchanges      = 256
	maxNameserverLookupDepth   = 12
	iterativeUDPSize           = 1232
)

var ErrRecursiveResolution = errors.New("dns: recursive resolution failed")

type recursiveDNSExchange func(context.Context, *mdns.Msg, netip.Addr) (*mdns.Msg, error)

type IterativeResolver struct {
	rootHints             *RootHintsManager
	exchange              recursiveDNSExchange
	forwarderExchange     recursiveForwarderExchange
	forwarders            []UpstreamForwarder
	conditionalMu         sync.RWMutex
	conditionalRules      []ConditionalForwardRule
	clientGroupRules      []ClientGroupForwardRule
	forwarderHealthMu     sync.Mutex
	forwarderHealth       forwarderHealthState
	policyForwarderHealth map[string]*forwarderHealthState
	negativeTrustMu       sync.RWMutex
	negativeTrust         []NegativeTrustAnchor
	anchors               []*mdns.DS
}

type recursiveResolutionState struct {
	rootKeys                   []*mdns.DNSKEY
	rootSignatures             []*mdns.RRSIG
	rootLoaded                 bool
	checkingDisabled           bool
	ignoreNegativeTrustAnchors bool
	now                        time.Time
	exchanges                  int
	visiting                   map[string]bool
	trustedKeys                map[string][]*mdns.DNSKEY
}

// NewIterativeResolver creates a root-to-authority resolver using the current
// primed root hints and DNSSEC trust anchors.
func NewIterativeResolver(rootHints *RootHintsManager, forwarders ...UpstreamForwarder) *IterativeResolver {
	return &IterativeResolver{rootHints: rootHints, exchange: exchangeRecursiveDNS,
		forwarderExchange: exchangeRecursiveForwarder, forwarders: append([]UpstreamForwarder(nil), forwarders...), anchors: DefaultRootTrustAnchors()}
}

// SetConditionalForwardRules replaces the resolver's ordered forwarding
// overrides after validating their match expressions and upstream pairs.
func (r *IterativeResolver) SetConditionalForwardRules(rules []ConditionalForwardRule) error {
	if r == nil {
		return errors.New("dns: conditional forwarding requires a resolver")
	}
	validated, err := ValidateConditionalForwardRules(rules)
	if err != nil {
		return err
	}
	r.conditionalMu.Lock()
	r.conditionalRules = validated
	r.conditionalMu.Unlock()
	r.resetPolicyForwarderHealth()
	return nil
}

func (r *IterativeResolver) matchConditionalForwardRule(client netip.Addr, question string) (ConditionalForwardRule, bool) {
	r.conditionalMu.RLock()
	defer r.conditionalMu.RUnlock()
	return SelectConditionalForwardRule(r.conditionalRules, client, question)
}

// SetClientGroupForwardRules replaces the resolver's ordered client-group
// upstream overrides after validating their IP and subnet matchers.
func (r *IterativeResolver) SetClientGroupForwardRules(rules []ClientGroupForwardRule) error {
	if r == nil {
		return errors.New("dns: client-group forwarding requires a resolver")
	}
	validated, err := ValidateClientGroupForwardRules(rules)
	if err != nil {
		return err
	}
	r.conditionalMu.Lock()
	r.clientGroupRules = validated
	r.conditionalMu.Unlock()
	r.resetPolicyForwarderHealth()
	return nil
}

func (r *IterativeResolver) matchClientGroupForwardRuleForIdentity(credentialID string, client netip.Addr) (ClientGroupForwardRule, bool) {
	r.conditionalMu.RLock()
	defer r.conditionalMu.RUnlock()
	return SelectClientGroupForwardRuleForIdentity(r.clientGroupRules, credentialID, client)
}

func (r *IterativeResolver) resetPolicyForwarderHealth() {
	r.forwarderHealthMu.Lock()
	r.policyForwarderHealth = make(map[string]*forwarderHealthState)
	r.forwarderHealthMu.Unlock()
}

func (r *IterativeResolver) selectForwarderPair(client netip.Addr, question string) ([]UpstreamForwarder, string, bool) {
	return r.selectForwarderPairForIdentity("", client, question)
}

func (r *IterativeResolver) selectForwarderPairForIdentity(credentialID string, client netip.Addr, question string) ([]UpstreamForwarder, string, bool) {
	if group, ok := r.matchClientGroupForwardRuleForIdentity(credentialID, client); ok {
		return []UpstreamForwarder{group.Primary, group.Secondary}, clientGroupForwarderHealthKey(group), true
	}
	if rule, ok := r.matchConditionalForwardRule(client, question); ok {
		return []UpstreamForwarder{rule.Primary, rule.Secondary}, conditionalForwarderHealthKey(rule), true
	}
	if len(r.forwarders) > 0 {
		return append([]UpstreamForwarder(nil), r.forwarders...), "default", true
	}
	return nil, "", false
}

func newIterativeResolver(rootHints *RootHintsManager, exchange recursiveDNSExchange, anchors []*mdns.DS) *IterativeResolver {
	return &IterativeResolver{rootHints: rootHints, exchange: exchange, anchors: anchors}
}

// Resolve implements the callback used by Authoritative for ACL-approved
// recursive requests. Validation and network failures return SERVFAIL.
func (r *IterativeResolver) Resolve(ctx context.Context, request *mdns.Msg) *mdns.Msg {
	response, err := r.ResolveMsg(ctx, request)
	if err != nil {
		failure := rcodeResponse(request, mdns.RcodeServerFailure, false)
		if errors.Is(err, ErrDNSSECBogus) || errors.Is(err, ErrDNSSECUnsupported) {
			addRecursiveDNSSECEDE(failure, request, err)
		}
		return failure
	}
	return response
}

func addRecursiveDNSSECEDE(response, request *mdns.Msg, err error) {
	if response == nil || request == nil || request.IsEdns0() == nil {
		return
	}
	requestEDNS := request.IsEdns0()
	response.SetEdns0(requestEDNS.UDPSize(), requestEDNS.Do())
	infoCode := uint16(mdns.ExtendedErrorCodeDNSBogus)
	text := "DNSSEC validation failed"
	if errors.Is(err, ErrDNSSECUnsupported) {
		infoCode = mdns.ExtendedErrorCodeDNSSECIndeterminate
		text = "DNSSEC validation is unsupported"
	}
	response.IsEdns0().Option = append(response.IsEdns0().Option, &mdns.EDNS0_EDE{InfoCode: infoCode, ExtraText: text})
}

// ResolveMsg performs an iterative, QNAME-minimized lookup and returns an
// error when the delegation chain or secure answer cannot be authenticated.
func (r *IterativeResolver) ResolveMsg(ctx context.Context, request *mdns.Msg) (*mdns.Msg, error) {
	return r.resolveMsg(ctx, request, false)
}

func (r *IterativeResolver) resolveMsg(ctx context.Context, request *mdns.Msg, ignoreNegativeTrustAnchors bool) (*mdns.Msg, error) {
	if r == nil || r.rootHints == nil || r.exchange == nil || request == nil || request.Opcode != mdns.OpcodeQuery ||
		len(request.Question) != 1 || request.Question[0].Qclass != mdns.ClassINET {
		return nil, ErrRecursiveResolution
	}
	question := request.Question[0]
	questions, err := MinimizedQuestions(question.Name, question.Qtype, question.Qclass)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, iterativeResolutionTimeout)
	defer cancel()
	state := &recursiveResolutionState{
		now: time.Now().UTC(), visiting: make(map[string]bool), trustedKeys: make(map[string][]*mdns.DNSKEY),
		checkingDisabled: request.CheckingDisabled, ignoreNegativeTrustAnchors: ignoreNegativeTrustAnchors,
	}
	clientAddress := recursiveClientAddress(ctx)
	if pair, healthKey, ok := r.selectForwarderPairForIdentity(recursiveClientCredential(ctx), clientAddress, question.Name); ok {
		if response, forwarded := r.resolveConfiguredForwarders(ctx, request, state, pair, healthKey); forwarded {
			return response, nil
		}
	}
	var response *mdns.Msg
	secure := false
	for index, minimized := range questions {
		response, secure, err = r.resolveMinimized(ctx, minimized, state, 0)
		if err != nil {
			return nil, err
		}
		if response.Rcode == mdns.RcodeNameError && index == len(questions)-1 {
			break
		}
	}
	if response == nil {
		return nil, ErrRecursiveResolution
	}
	response, secure, err = followRecursiveAliases(question, response, secure, func(target mdns.Question) (*mdns.Msg, bool, error) {
		targetQuestions, err := MinimizedQuestions(target.Name, target.Qtype, target.Qclass)
		if err != nil {
			return nil, false, err
		}
		var targetResponse *mdns.Msg
		targetSecure := false
		for index, minimized := range targetQuestions {
			targetResponse, targetSecure, err = r.resolveMinimized(ctx, minimized, state, 0)
			if err != nil {
				return nil, false, err
			}
			if targetResponse.Rcode == mdns.RcodeNameError && index == len(targetQuestions)-1 {
				break
			}
		}
		return targetResponse, targetSecure, nil
	})
	if err != nil {
		return nil, err
	}
	response.Id = request.Id
	response.Question = append([]mdns.Question(nil), request.Question...)
	response.Authoritative = false
	response.RecursionDesired = request.RecursionDesired
	response.RecursionAvailable = true
	response.AuthenticatedData = secure && !request.CheckingDisabled
	response.CheckingDisabled = request.CheckingDisabled
	if !requestDNSSECOK(request) && question.Qtype != mdns.TypeRRSIG {
		stripResponseSignatures(response)
	}
	return response, nil
}

func (r *IterativeResolver) resolveMinimized(ctx context.Context, question mdns.Question,
	state *recursiveResolutionState, lookupDepth int) (*mdns.Msg, bool, error) {
	if lookupDepth > maxNameserverLookupDepth {
		return nil, false, ErrRecursiveResolution
	}
	visitKey := mdns.CanonicalName(question.Name) + "|" + mdns.TypeToString[question.Qtype]
	if state.visiting[visitKey] {
		return nil, false, ErrRecursiveResolution
	}
	state.visiting[visitKey] = true
	defer delete(state.visiting, visitKey)
	validationDisabled := state.checkingDisabled || r.dnssecValidationExcept(question.Name, state.now, state.ignoreNegativeTrustAnchors)
	if !validationDisabled {
		if err := r.loadRootKeys(ctx, state); err != nil {
			return nil, false, err
		}
	}
	servers := rootHintAddresses(r.rootHints.Servers())
	if len(servers) == 0 {
		return nil, false, ErrInvalidRootHints
	}
	parentZone := "."
	delegations := make([]DNSSECDelegationProof, 0, maxRecursiveDelegations)
	secure := !validationDisabled
	for depth := 0; depth < maxRecursiveDelegations; depth++ {
		response, err := r.exchangeServers(ctx, state, question, servers)
		if err != nil {
			return nil, false, err
		}
		if recursiveTerminalResponse(question, response) {
			if secure {
				trustedKeys, chainSecure, err := validateDNSSECKeyChainWithAnchors(state.rootKeys, state.rootSignatures,
					delegations, r.anchors, state.now)
				if err != nil {
					return nil, false, err
				}
				if chainSecure {
					state.trustedKeys = trustedKeys
					if question.Qtype == mdns.TypeRRSIG && hasDNSSECSignatures(response.Answer) {
						if hasNonSignatureAnswers(response.Answer) {
							if err := ValidateSecureDNSResponse(question, response, trustedKeys, state.now); err != nil {
								return nil, false, err
							}
						}
						if err := r.validateRecursiveRRSIGAnswer(ctx, question, response, state, lookupDepth); err != nil {
							return nil, false, err
						}
						return response, true, nil
					}
					if err := ValidateSecureDNSResponse(question, response, trustedKeys, state.now); err != nil {
						return nil, false, err
					}
				} else if !validInsecureRecursiveResponse(question, response) {
					return nil, false, ErrRecursiveResolution
				}
				return response, chainSecure, nil
			}
			if !validInsecureRecursiveResponse(question, response) {
				return nil, false, ErrRecursiveResolution
			}
			return response, false, nil
		}
		referral, ok := extractRecursiveReferral(response, question.Name, parentZone)
		if !ok {
			return nil, false, ErrRecursiveResolution
		}
		addresses := referral.addresses
		if len(addresses) == 0 {
			addresses, err = r.resolveNameserverAddresses(ctx, referral.names, state, lookupDepth)
			if err != nil {
				return nil, false, err
			}
		}
		if len(addresses) == 0 {
			return nil, false, ErrRecursiveResolution
		}
		if secure {
			proof, err := r.fetchDelegationProof(ctx, referral.zone, servers, addresses, state)
			if err != nil {
				return nil, false, err
			}
			delegations = append(delegations, proof)
			_, secure, err = validateDNSSECKeyChainWithAnchors(state.rootKeys, state.rootSignatures,
				delegations, r.anchors, state.now)
			if err != nil {
				return nil, false, err
			}
		} else {
			delegations = append(delegations, DNSSECDelegationProof{Name: referral.zone})
		}
		parentZone, servers = referral.zone, addresses
	}
	return nil, false, ErrRecursiveResolution
}

func (r *IterativeResolver) loadRootKeys(ctx context.Context, state *recursiveResolutionState) error {
	if state.rootLoaded {
		return nil
	}
	question := mdns.Question{Name: ".", Qtype: mdns.TypeDNSKEY, Qclass: mdns.ClassINET}
	response, err := r.exchangeServers(ctx, state, question, rootHintAddresses(r.rootHints.Servers()))
	if err != nil || !recursiveTerminalResponse(question, response) {
		return fmt.Errorf("%w: root DNSKEY query failed", ErrRecursiveResolution)
	}
	state.rootKeys, state.rootSignatures = rootDNSKEYAnswer(response)
	if err := validateRootDNSKEYSetWithAnchors(state.rootKeys, state.rootSignatures, r.anchors, state.now); err != nil {
		return err
	}
	state.rootLoaded = true
	return nil
}

func (r *IterativeResolver) fetchDelegationProof(ctx context.Context, zone string, parentServers, childServers []netip.Addr,
	state *recursiveResolutionState) (DNSSECDelegationProof, error) {
	question := mdns.Question{Name: zone, Qtype: mdns.TypeDS, Qclass: mdns.ClassINET}
	response, err := r.exchangeServers(ctx, state, question, parentServers)
	if err != nil || response.Rcode != mdns.RcodeSuccess || !response.Authoritative {
		return DNSSECDelegationProof{}, fmt.Errorf("%w: parent DS query failed for %s", ErrRecursiveResolution, zone)
	}
	proof := DNSSECDelegationProof{Name: zone, DSRcode: response.Rcode}
	for _, record := range response.Answer {
		switch value := record.(type) {
		case *mdns.DS:
			proof.DS = append(proof.DS, value)
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeDS {
				proof.DSSignatures = append(proof.DSSignatures, value)
			}
		}
	}
	if len(proof.DS) == 0 {
		soaFound := false
		for _, record := range response.Ns {
			if _, ok := record.(*mdns.SOA); ok {
				soaFound = true
			}
			switch value := record.(type) {
			case *mdns.NSEC, *mdns.NSEC3:
				proof.DSDenial = append(proof.DSDenial, record)
			case *mdns.RRSIG:
				proof.DSDenialSignatures = append(proof.DSDenialSignatures, value)
			}
		}
		if !soaFound || len(proof.DSDenial) == 0 {
			return DNSSECDelegationProof{}, fmt.Errorf("%w: parent omitted DS and denial proof for %s", ErrRecursiveResolution, zone)
		}
		return proof, nil
	}
	dnskeyQuestion := mdns.Question{Name: zone, Qtype: mdns.TypeDNSKEY, Qclass: mdns.ClassINET}
	dnskeyResponse, err := r.exchangeServers(ctx, state, dnskeyQuestion, childServers)
	if err != nil || !recursiveTerminalResponse(dnskeyQuestion, dnskeyResponse) {
		return DNSSECDelegationProof{}, fmt.Errorf("%w: child DNSKEY query failed for %s", ErrRecursiveResolution, zone)
	}
	proof.DNSKEYs, proof.DNSKEYSignatures = rootDNSKEYAnswer(dnskeyResponse)
	return proof, nil
}

func (r *IterativeResolver) resolveNameserverAddresses(ctx context.Context, names []string,
	state *recursiveResolutionState, lookupDepth int) ([]netip.Addr, error) {
	addresses := make([]netip.Addr, 0)
	for _, name := range names {
		for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
			question := mdns.Question{Name: name, Qtype: qtype, Qclass: mdns.ClassINET}
			response, _, err := r.resolveMinimized(ctx, question, state, lookupDepth+1)
			if err != nil {
				continue
			}
			for _, record := range response.Answer {
				var address netip.Addr
				switch value := record.(type) {
				case *mdns.A:
					parsed, ok := netip.AddrFromSlice(value.A)
					if ok {
						address = parsed.Unmap()
					}
				case *mdns.AAAA:
					parsed, ok := netip.AddrFromSlice(value.AAAA)
					if ok {
						address = parsed
					}
				}
				if address.IsValid() && netaddr.IsGloballyReachable(address) && !containsAddress(addresses, address) {
					addresses = append(addresses, address)
				}
			}
		}
	}
	return addresses, nil
}

func (r *IterativeResolver) exchangeServers(ctx context.Context, state *recursiveResolutionState,
	question mdns.Question, servers []netip.Addr) (*mdns.Msg, error) {
	rootAddresses := rootHintAddresses(r.rootHints.Servers())
	if slices.Equal(servers, rootAddresses) {
		request := new(mdns.Msg)
		request.SetQuestion(question.Name, question.Qtype)
		request.Question[0].Qclass = question.Qclass
		request.Id = mdns.Id()
		request.RecursionDesired = false
		request.SetEdns0(iterativeUDPSize, true)
		if response, ok := r.rootHints.localRootExchange(request); ok {
			return response, nil
		}
	}
	var lastErr error
	for _, server := range servers {
		state.exchanges++
		if state.exchanges > maxRecursiveExchanges {
			return nil, ErrRecursiveResolution
		}
		request := new(mdns.Msg)
		request.SetQuestion(question.Name, question.Qtype)
		request.Question[0].Qclass = question.Qclass
		request.Id = mdns.Id()
		request.RecursionDesired = false
		request.SetEdns0(iterativeUDPSize, true)
		queryCtx, cancel := context.WithTimeout(ctx, iterativeExchangeTimeout)
		response, err := r.exchange(queryCtx, request, server)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if !recursiveResponseMatches(request, response) || !response.Response || response.Truncated {
			lastErr = ErrRecursiveResolution
			continue
		}
		if response.Rcode == mdns.RcodeServerFailure || response.Rcode == mdns.RcodeRefused {
			lastErr = fmt.Errorf("dns: upstream returned %s", mdns.RcodeToString[response.Rcode])
			continue
		}
		return response, nil
	}
	if lastErr == nil {
		lastErr = ErrRecursiveResolution
	}
	return nil, lastErr
}

func exchangeRecursiveDNS(ctx context.Context, request *mdns.Msg, address netip.Addr) (*mdns.Msg, error) {
	server := net.JoinHostPort(address.String(), "53")
	client := &mdns.Client{Net: "udp", Timeout: iterativeExchangeTimeout}
	response, _, err := client.ExchangeContext(ctx, request, server)
	if err != nil {
		return nil, err
	}
	if response != nil && response.Truncated {
		client.Net = "tcp"
		response, _, err = client.ExchangeContext(ctx, request.Copy(), server)
	}
	return response, err
}

func rootHintAddresses(servers []RootServer) []netip.Addr {
	addresses := make([]netip.Addr, 0, len(servers)*2)
	for _, server := range servers {
		for _, address := range server.Addresses {
			if address.IsValid() && netaddr.IsGloballyReachable(address) && !containsAddress(addresses, address) {
				addresses = append(addresses, address)
			}
		}
	}
	return addresses
}

func containsAddress(values []netip.Addr, candidate netip.Addr) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func recursiveTerminalResponse(question mdns.Question, response *mdns.Msg) bool {
	if response == nil || !response.Authoritative || response.Truncated ||
		(response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError) ||
		!recursiveQuestionMatches(question, response) {
		return false
	}
	if response.Rcode == mdns.RcodeSuccess && len(response.Answer) > 0 && !recursivePositiveAnswerMatches(question, response) {
		return false
	}
	if response.Rcode == mdns.RcodeNameError || len(response.Answer) == 0 {
		for _, record := range response.Ns {
			if _, ok := record.(*mdns.SOA); ok {
				return true
			}
		}
		return false
	}
	return true
}

func recursivePositiveAnswerMatches(question mdns.Question, response *mdns.Msg) bool {
	name := mdns.CanonicalName(question.Name)
	for _, record := range response.Answer {
		if record == nil || record.Header() == nil || record.Header().Class != question.Qclass {
			continue
		}
		header := record.Header()
		owner := mdns.CanonicalName(header.Name)
		if owner == name && (header.Rrtype == question.Qtype || header.Rrtype == mdns.TypeCNAME ||
			question.Qtype == mdns.TypeANY || question.Qtype == mdns.TypeRRSIG && header.Rrtype == mdns.TypeRRSIG) {
			return true
		}
		if header.Rrtype == mdns.TypeDNAME && owner != name && mdns.IsSubDomain(owner, name) {
			return true
		}
	}
	return false
}

func recursiveQuestionMatches(question mdns.Question, response *mdns.Msg) bool {
	return response != nil && len(response.Question) == 1 &&
		strings.EqualFold(mdns.CanonicalName(response.Question[0].Name), mdns.CanonicalName(question.Name)) &&
		response.Question[0].Qtype == question.Qtype && response.Question[0].Qclass == question.Qclass
}

func validInsecureRecursiveResponse(question mdns.Question, response *mdns.Msg) bool {
	return recursiveTerminalResponse(question, response)
}

func requestDNSSECOK(request *mdns.Msg) bool {
	option := request.IsEdns0()
	return option != nil && option.Do()
}

func stripResponseSignatures(response *mdns.Msg) {
	if response == nil {
		return
	}
	strip := func(records []mdns.RR) []mdns.RR {
		filtered := records[:0]
		for _, record := range records {
			if record == nil || record.Header() == nil || record.Header().Rrtype != mdns.TypeRRSIG {
				filtered = append(filtered, record)
			}
		}
		return filtered
	}
	response.Answer = strip(response.Answer)
	response.Ns = strip(response.Ns)
	response.Extra = strip(response.Extra)
}
