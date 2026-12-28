package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ameshkov/dnscrypt/v2"
	mdns "github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/webappsgo/redxt/src/retry"
)

type UpstreamForwarder struct {
	Endpoint  string
	Transport string
}

type recursiveForwarderExchange func(context.Context, *mdns.Msg, UpstreamForwarder) (*mdns.Msg, error)

type dnscryptForwarderSession struct {
	mu        sync.Mutex
	client    *dnscrypt.Client
	info      *dnscrypt.ResolverInfo
	refreshAt time.Time
	lastUsed  time.Time
}

type dnscryptForwarderClient struct {
	client *dnscrypt.Client
	info   *dnscrypt.ResolverInfo
}

const maxDNSCryptForwarderSessions = 16

var dnscryptForwarderSessionsMu sync.Mutex
var dnscryptForwarderSessions = make(map[string]*dnscryptForwarderSession)

const (
	forwarderProbeTimeout       = iterativeExchangeTimeout
	forwarderLatencyThreshold   = 2500 * time.Millisecond
	forwarderSlowProbeThreshold = 3
	forwarderSERVFAILThreshold  = 2
	forwarderFailbackCooldown   = 60 * time.Second
)

type forwarderHealthState struct {
	active        int
	servfail      []int
	slow          []int
	healthy       []bool
	latency       []float64
	checkedAt     []time.Time
	failbackAfter time.Time
}

// ForwarderHealth reports the latest observed health for one configured
// upstream without exposing its endpoint as a metric label.
type ForwarderHealth struct {
	Name                 string
	Transport            string
	Healthy              bool
	Active               bool
	LatencySeconds       float64
	LastCheckUnixSeconds float64
}

func (r *IterativeResolver) resolveConfiguredForwarders(ctx context.Context, request *mdns.Msg,
	state *recursiveResolutionState, forwarders []UpstreamForwarder, healthKey string) (*mdns.Msg, bool) {
	if r.forwarderExchange == nil || len(forwarders) == 0 || request.Question[0].Qtype == mdns.TypeRRSIG {
		return nil, false
	}
	question := request.Question[0]
	indices := make([]int, len(forwarders))
	for index := range indices {
		indices[index] = index
	}
	if healthKey == "default" {
		indices = r.forwarderCandidates()
		forwarders = r.forwarders
	} else if healthKey != "" {
		indices = r.policyForwarderCandidates(healthKey, len(forwarders))
	}
	for _, index := range indices {
		if index < 0 || index >= len(forwarders) {
			continue
		}
		forwarder := forwarders[index]
		upstreamRequest := new(mdns.Msg)
		upstreamRequest.SetQuestion(question.Name, question.Qtype)
		upstreamRequest.Question[0].Qclass = question.Qclass
		upstreamRequest.Id = mdns.Id()
		upstreamRequest.RecursionDesired = true
		upstreamRequest.CheckingDisabled = request.CheckingDisabled
		upstreamRequest.SetEdns0(iterativeUDPSize, true)
		started := time.Now()
		response, err := r.forwarderExchange(ctx, upstreamRequest, forwarder)
		elapsed := time.Since(started)
		if err != nil || !forwarderResponseMatches(upstreamRequest, response) {
			if healthKey == "default" {
				r.recordForwarderFailure(index, response != nil && response.Rcode == mdns.RcodeServerFailure, time.Now())
			} else if healthKey != "" {
				r.recordPolicyForwarderFailure(healthKey, len(forwarders), index, response != nil && response.Rcode == mdns.RcodeServerFailure, time.Now())
			}
			continue
		}
		if healthKey == "default" {
			r.recordForwarderSuccess(index, elapsed, time.Now())
		} else if healthKey != "" {
			r.recordPolicyForwarderSuccess(healthKey, len(forwarders), index, elapsed, time.Now())
		}
		secure := false
		if !state.checkingDisabled && !r.dnssecValidationExcept(question.Name, state.now, state.ignoreNegativeTrustAnchors) {
			signerNames := recursiveResponseSignerNames(response)
			if len(signerNames) == 0 {
				continue
			}
			secure = true
			for _, signerName := range signerNames {
				keyQuestion := mdns.Question{Name: signerName, Qtype: mdns.TypeDNSKEY, Qclass: mdns.ClassINET}
				_, chainSecure, keyErr := r.resolveMinimizedPlan(ctx, keyQuestion, state, 0)
				if keyErr != nil || !chainSecure || len(state.trustedKeys[mdns.CanonicalName(signerName)]) == 0 {
					secure = false
					break
				}
			}
			if !secure || ValidateSecureDNSResponse(question, response, state.trustedKeys, state.now) != nil {
				continue
			}
		}
		return prepareForwardedResponse(response, request, secure), true
	}
	return nil, false
}

// ProbeForwarders refreshes upstream reachability independently of client
// traffic. The built-in health_probe scheduler calls this every 30 seconds.
func (r *IterativeResolver) ProbeForwarders(ctx context.Context) {
	if r == nil || r.forwarderExchange == nil {
		return
	}
	r.probeForwarderPair(ctx, "default", r.forwarders)
	r.conditionalMu.RLock()
	conditionalRules := append([]ConditionalForwardRule(nil), r.conditionalRules...)
	clientGroupRules := append([]ClientGroupForwardRule(nil), r.clientGroupRules...)
	r.conditionalMu.RUnlock()
	for _, rule := range conditionalRules {
		if !rule.Enabled {
			continue
		}
		r.probeForwarderPair(ctx, conditionalForwarderHealthKey(rule), []UpstreamForwarder{rule.Primary, rule.Secondary})
	}
	for _, rule := range clientGroupRules {
		if !rule.Enabled {
			continue
		}
		r.probeForwarderPair(ctx, clientGroupForwarderHealthKey(rule), []UpstreamForwarder{rule.Primary, rule.Secondary})
	}
}

func (r *IterativeResolver) probeForwarderPair(ctx context.Context, healthKey string, forwarders []UpstreamForwarder) {
	if len(forwarders) == 0 {
		return
	}
	indices := r.policyForwarderProbeCandidates(healthKey, len(forwarders), time.Now())
	for _, index := range indices {
		probeCtx, cancel := context.WithTimeout(ctx, forwarderProbeTimeout)
		request := new(mdns.Msg)
		request.SetQuestion(".", mdns.TypeNS)
		request.RecursionDesired = true
		request.Id = mdns.Id()
		started := time.Now()
		response, err := r.forwarderExchange(probeCtx, request, forwarders[index])
		cancel()
		elapsed := time.Since(started)
		if err != nil || !forwarderProbeResponseMatches(request, response) {
			if healthKey == "default" {
				r.recordForwarderFailure(index, response != nil && response.Rcode == mdns.RcodeServerFailure, time.Now())
			} else {
				r.recordPolicyForwarderFailure(healthKey, len(forwarders), index, response != nil && response.Rcode == mdns.RcodeServerFailure, time.Now())
			}
			continue
		}
		if healthKey == "default" {
			r.recordForwarderSuccess(index, elapsed, time.Now())
		} else {
			r.recordPolicyForwarderSuccess(healthKey, len(forwarders), index, elapsed, time.Now())
		}
	}
}

func forwarderProbeResponseMatches(request, response *mdns.Msg) bool {
	return response != nil && response.Response && !response.Truncated &&
		response.Id == request.Id && len(response.Question) == 1 &&
		mdns.CanonicalName(response.Question[0].Name) == mdns.CanonicalName(request.Question[0].Name) &&
		response.Question[0].Qtype == request.Question[0].Qtype &&
		response.Question[0].Qclass == request.Question[0].Qclass &&
		response.Rcode == mdns.RcodeSuccess && (len(response.Answer) > 0 || len(response.Ns) > 0)
}

func (r *IterativeResolver) forwarderCandidates() []int {
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	r.normalizeForwarderHealthLocked()
	active := r.forwarderHealth.active
	if active == 0 && len(r.forwarders) > 1 {
		return []int{0, 1}
	}
	return []int{active}
}

func (r *IterativeResolver) forwarderProbeCandidates(now time.Time) []int {
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	r.normalizeForwarderHealthLocked()
	if r.forwarderHealth.active == 1 && now.Before(r.forwarderHealth.failbackAfter) {
		return []int{1}
	}
	indices := make([]int, len(r.forwarders))
	for index := range indices {
		indices[index] = index
	}
	return indices
}

func (r *IterativeResolver) normalizeForwarderHealthLocked() {
	if len(r.forwarderHealth.servfail) != len(r.forwarders) {
		r.forwarderHealth = forwarderHealthState{
			servfail: make([]int, len(r.forwarders)), slow: make([]int, len(r.forwarders)),
			healthy: make([]bool, len(r.forwarders)), latency: make([]float64, len(r.forwarders)),
			checkedAt: make([]time.Time, len(r.forwarders)),
		}
	}
	if r.forwarderHealth.active < 0 || r.forwarderHealth.active >= len(r.forwarders) {
		r.forwarderHealth.active = 0
	}
}

func (r *IterativeResolver) policyForwarderHealthLocked(key string, count int) *forwarderHealthState {
	if key == "default" {
		r.normalizeForwarderHealthLocked()
		return &r.forwarderHealth
	}
	if r.policyForwarderHealth == nil {
		r.policyForwarderHealth = make(map[string]*forwarderHealthState)
	}
	state := r.policyForwarderHealth[key]
	if state == nil || len(state.servfail) != count {
		state = newForwarderHealthState(count)
		r.policyForwarderHealth[key] = state
	}
	if state.active < 0 || state.active >= count {
		state.active = 0
	}
	return state
}

func newForwarderHealthState(count int) *forwarderHealthState {
	return &forwarderHealthState{servfail: make([]int, count), slow: make([]int, count),
		healthy: make([]bool, count), latency: make([]float64, count), checkedAt: make([]time.Time, count)}
}

func (r *IterativeResolver) policyForwarderCandidates(key string, count int) []int {
	if key == "default" {
		return r.forwarderCandidates()
	}
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	state := r.policyForwarderHealthLocked(key, count)
	return forwarderCandidatesForState(state, count)
}

func (r *IterativeResolver) policyForwarderProbeCandidates(key string, count int, now time.Time) []int {
	if key == "default" {
		return r.forwarderProbeCandidates(now)
	}
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	state := r.policyForwarderHealthLocked(key, count)
	return forwarderProbeCandidatesForState(state, count, now)
}

func forwarderCandidatesForState(state *forwarderHealthState, count int) []int {
	if count == 0 {
		return nil
	}
	if state.active == 0 && count > 1 {
		return []int{0, 1}
	}
	return []int{state.active}
}

func forwarderProbeCandidatesForState(state *forwarderHealthState, count int, now time.Time) []int {
	if count == 0 {
		return nil
	}
	if state.active == 1 && now.Before(state.failbackAfter) {
		return []int{1}
	}
	indices := make([]int, count)
	for index := range indices {
		indices[index] = index
	}
	return indices
}

// ForwarderHealth returns a stable snapshot for the configured upstreams.
func (r *IterativeResolver) ForwarderHealth() []ForwarderHealth {
	if r == nil {
		return nil
	}
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	r.normalizeForwarderHealthLocked()
	health := make([]ForwarderHealth, len(r.forwarders))
	for index, forwarder := range r.forwarders {
		name := "primary"
		if index > 0 {
			name = "secondary"
		}
		checkedAt := r.forwarderHealth.checkedAt[index]
		var checkedAtUnix float64
		if !checkedAt.IsZero() {
			checkedAtUnix = float64(checkedAt.UnixNano()) / float64(time.Second)
		}
		health[index] = ForwarderHealth{Name: name, Transport: strings.ToLower(strings.TrimSpace(forwarder.Transport)),
			Healthy: r.forwarderHealth.healthy[index], Active: r.forwarderHealth.active == index,
			LatencySeconds: r.forwarderHealth.latency[index], LastCheckUnixSeconds: checkedAtUnix}
	}
	return health
}

// ForwardersHealthy reports whether every configured forwarder pair has at
// least one upstream that passed its most recent scheduled probe.
func (r *IterativeResolver) ForwardersHealthy() (configured, healthy bool) {
	if r == nil {
		return false, false
	}
	r.conditionalMu.RLock()
	conditionalRules := append([]ConditionalForwardRule(nil), r.conditionalRules...)
	clientGroupRules := append([]ClientGroupForwardRule(nil), r.clientGroupRules...)
	r.conditionalMu.RUnlock()

	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	if len(r.forwarders) > 0 {
		configured = true
		r.normalizeForwarderHealthLocked()
		if !forwarderPairHealthy(&r.forwarderHealth) {
			return configured, false
		}
	}
	for _, rule := range conditionalRules {
		if !rule.Enabled {
			continue
		}
		configured = true
		if !forwarderPairHealthy(r.policyForwarderHealthLocked(conditionalForwarderHealthKey(rule), 2)) {
			return configured, false
		}
	}
	for _, rule := range clientGroupRules {
		if !rule.Enabled {
			continue
		}
		configured = true
		if !forwarderPairHealthy(r.policyForwarderHealthLocked(clientGroupForwarderHealthKey(rule), 2)) {
			return configured, false
		}
	}
	if !configured {
		return false, false
	}
	return true, true
}

func forwarderPairHealthy(state *forwarderHealthState) bool {
	for _, healthy := range state.healthy {
		if healthy {
			return true
		}
	}
	return false
}

func (r *IterativeResolver) recordForwarderFailure(index int, servfail bool, now time.Time) {
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	r.normalizeForwarderHealthLocked()
	recordForwarderFailureState(&r.forwarderHealth, len(r.forwarders), index, servfail, now)
}

func (r *IterativeResolver) recordForwarderSuccess(index int, elapsed time.Duration, now time.Time) {
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	r.normalizeForwarderHealthLocked()
	recordForwarderSuccessState(&r.forwarderHealth, len(r.forwarders), index, elapsed, now)
}

func (r *IterativeResolver) recordPolicyForwarderFailure(key string, count, index int, servfail bool, now time.Time) {
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	state := r.policyForwarderHealthLocked(key, count)
	recordForwarderFailureState(state, count, index, servfail, now)
}

func (r *IterativeResolver) recordPolicyForwarderSuccess(key string, count, index int, elapsed time.Duration, now time.Time) {
	r.forwarderHealthMu.Lock()
	defer r.forwarderHealthMu.Unlock()
	state := r.policyForwarderHealthLocked(key, count)
	recordForwarderSuccessState(state, count, index, elapsed, now)
}

func recordForwarderFailureState(state *forwarderHealthState, count, index int, servfail bool, now time.Time) {
	if index < 0 || index >= count {
		return
	}
	if servfail && !now.IsZero() {
		state.servfail[index]++
		state.healthy[index] = false
		state.checkedAt[index] = now
		if state.servfail[index] < forwarderSERVFAILThreshold {
			return
		}
	} else {
		state.servfail[index] = 0
		state.healthy[index] = false
		state.checkedAt[index] = now
	}
	if index == 0 && state.active == 1 {
		state.failbackAfter = now.Add(forwarderFailbackCooldown)
		state.slow[index] = 0
		return
	}
	if index == state.active && index == 0 && count > 1 {
		state.active = 1
		state.failbackAfter = now.Add(forwarderFailbackCooldown)
	}
}

func recordForwarderSuccessState(state *forwarderHealthState, count, index int, elapsed time.Duration, now time.Time) {
	if index < 0 || index >= count {
		return
	}
	state.servfail[index] = 0
	state.healthy[index] = true
	state.latency[index] = elapsed.Seconds()
	state.checkedAt[index] = now
	if elapsed > forwarderLatencyThreshold {
		state.slow[index]++
	} else {
		state.slow[index] = 0
	}
	if index == 0 && state.active == 1 {
		if elapsed <= forwarderLatencyThreshold && !now.Before(state.failbackAfter) {
			state.active = 0
			state.failbackAfter = time.Time{}
			state.slow[index] = 0
		} else if state.slow[index] >= forwarderSlowProbeThreshold {
			state.failbackAfter = now.Add(forwarderFailbackCooldown)
			state.slow[index] = 0
		}
		return
	}
	if index == state.active && index == 0 && count > 1 && state.slow[index] >= forwarderSlowProbeThreshold {
		state.active = 1
		state.failbackAfter = now.Add(forwarderFailbackCooldown)
		state.slow[index] = 0
	}
}

func (r *IterativeResolver) resolveMinimizedPlan(ctx context.Context, question mdns.Question,
	state *recursiveResolutionState, lookupDepth int) (*mdns.Msg, bool, error) {
	questions, err := MinimizedQuestions(question.Name, question.Qtype, question.Qclass)
	if err != nil {
		return nil, false, err
	}
	var response *mdns.Msg
	secure := false
	for index, minimized := range questions {
		response, secure, err = r.resolveMinimized(ctx, minimized, state, lookupDepth)
		if err != nil {
			return nil, false, err
		}
		if response.Rcode == mdns.RcodeNameError && index == len(questions)-1 {
			break
		}
	}
	return response, secure, nil
}

func forwarderResponseMatches(request, response *mdns.Msg) bool {
	return response != nil && response.Response && !response.Truncated && recursiveResponseMatches(request, response) &&
		(response.Rcode == mdns.RcodeSuccess || response.Rcode == mdns.RcodeNameError) &&
		(response.Rcode != mdns.RcodeSuccess || len(response.Answer) == 0 || recursivePositiveAnswerMatches(request.Question[0], response))
}

func recursiveResponseSignerNames(response *mdns.Msg) []string {
	if response == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var names []string
	for _, section := range [][]mdns.RR{response.Answer, response.Ns} {
		for _, record := range section {
			signature, ok := record.(*mdns.RRSIG)
			if !ok || signature.TypeCovered == mdns.TypeRRSIG || signature.SignerName == "" {
				continue
			}
			name := mdns.CanonicalName(signature.SignerName)
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return names
}

func prepareForwardedResponse(upstream, request *mdns.Msg, secure bool) *mdns.Msg {
	response := upstream.Copy()
	response.Id = request.Id
	response.Question = append([]mdns.Question(nil), request.Question...)
	response.Authoritative = false
	response.RecursionDesired = request.RecursionDesired
	response.RecursionAvailable = true
	response.AuthenticatedData = secure && !request.CheckingDisabled
	response.CheckingDisabled = request.CheckingDisabled
	response.Extra = stripOPTRecords(response.Extra)
	if option := request.IsEdns0(); option != nil {
		response.SetEdns0(option.UDPSize(), option.Do())
	}
	if !requestDNSSECOK(request) && request.Question[0].Qtype != mdns.TypeRRSIG {
		stripResponseSignatures(response)
	}
	return response
}

func stripOPTRecords(records []mdns.RR) []mdns.RR {
	filtered := records[:0]
	for _, record := range records {
		if record == nil || record.Header() == nil || record.Header().Rrtype != mdns.TypeOPT {
			filtered = append(filtered, record)
		}
	}
	return filtered
}

func exchangeRecursiveForwarder(ctx context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
	if strings.EqualFold(strings.TrimSpace(forwarder.Transport), "dnscrypt") {
		return exchangeRecursiveDNSCryptForwarder(ctx, request, forwarder.Endpoint)
	}
	endpoint, err := url.Parse(strings.TrimSpace(forwarder.Endpoint))
	if err != nil || endpoint.Host == "" || endpoint.Scheme != strings.ToLower(strings.TrimSpace(forwarder.Transport)) {
		return nil, errors.New("invalid DNS forwarder endpoint")
	}
	transport := strings.ToLower(forwarder.Transport)
	switch transport {
	case "udp", "tcp", "tls":
		return exchangeRecursiveStreamForwarder(ctx, request, endpoint, transport)
	case "https":
		return exchangeRecursiveHTTPSForwarder(ctx, request, endpoint)
	case "quic":
		return exchangeRecursiveQUICForwarder(ctx, request, endpoint)
	default:
		return nil, errors.New("unsupported DNS forwarder transport")
	}
}

func exchangeRecursiveDNSCryptForwarder(ctx context.Context, request *mdns.Msg, stamp string) (*mdns.Msg, error) {
	if request == nil {
		return nil, errors.New("invalid DNSCrypt forwarder request")
	}
	ctx, cancel := context.WithTimeout(ctx, iterativeExchangeTimeout)
	defer cancel()
	client, err := getDNSCryptForwarderClient(ctx, stamp)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: iterativeExchangeTimeout}
	conn, err := dialer.DialContext(ctx, "udp", client.info.ServerAddress)
	if err != nil {
		return nil, err
	}
	response, exchangeErr := client.client.ExchangeConn(conn, request.Copy(), client.info)
	_ = conn.Close()
	if exchangeErr != nil || response == nil || !response.Truncated {
		return response, exchangeErr
	}
	tcpConn, err := dialer.DialContext(ctx, "tcp", client.info.ServerAddress)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tcpConn.Close() }()
	return client.client.ExchangeConn(tcpConn, request.Copy(), client.info)
}

func getDNSCryptForwarderClient(ctx context.Context, stamp string) (dnscryptForwarderClient, error) {
	session := getDNSCryptForwarderSession(stamp)
	session.mu.Lock()
	defer session.mu.Unlock()
	now := time.Now()
	if session.info != nil && now.Before(session.refreshAt) && now.Before(time.Unix(int64(session.info.ResolverCert.NotAfter), 0)) {
		return dnscryptForwarderClient{client: session.client, info: session.info}, nil
	}
	timeout := iterativeExchangeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return dnscryptForwarderClient{}, ctx.Err()
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	client := &dnscrypt.Client{Net: "udp", Timeout: timeout, UDPSize: 4096}
	info, err := client.Dial(stamp)
	if err != nil && ctx.Err() == nil {
		tcpTimeout := iterativeExchangeTimeout
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < tcpTimeout {
			tcpTimeout = time.Until(deadline)
		}
		tcpClient := &dnscrypt.Client{Net: "tcp", Timeout: tcpTimeout, UDPSize: 4096}
		info, err = tcpClient.Dial(stamp)
	}
	if err != nil {
		if session.info != nil && now.Before(time.Unix(int64(session.info.ResolverCert.NotAfter), 0)) {
			session.refreshAt = now.Add(time.Minute)
			return dnscryptForwarderClient{client: session.client, info: session.info}, nil
		}
		return dnscryptForwarderClient{}, err
	}
	session.client = client
	session.info = info
	session.refreshAt = now.Add(time.Hour)
	if expires := time.Unix(int64(info.ResolverCert.NotAfter), 0); expires.Before(session.refreshAt) {
		session.refreshAt = expires
	}
	return dnscryptForwarderClient{client: session.client, info: session.info}, nil
}

func getDNSCryptForwarderSession(stamp string) *dnscryptForwarderSession {
	dnscryptForwarderSessionsMu.Lock()
	defer dnscryptForwarderSessionsMu.Unlock()
	if session := dnscryptForwarderSessions[stamp]; session != nil {
		session.lastUsed = time.Now()
		return session
	}
	if len(dnscryptForwarderSessions) >= maxDNSCryptForwarderSessions {
		oldestStamp := ""
		var oldest time.Time
		for cachedStamp, session := range dnscryptForwarderSessions {
			if oldestStamp == "" || session.lastUsed.Before(oldest) {
				oldestStamp = cachedStamp
				oldest = session.lastUsed
			}
		}
		delete(dnscryptForwarderSessions, oldestStamp)
	}
	session := &dnscryptForwarderSession{lastUsed: time.Now()}
	dnscryptForwarderSessions[stamp] = session
	return session
}

func exchangeRecursiveStreamForwarder(ctx context.Context, request *mdns.Msg, endpoint *url.URL, transport string) (*mdns.Msg, error) {
	address := dnsForwarderAddress(endpoint, transport)
	client := &mdns.Client{Net: transport, Timeout: iterativeExchangeTimeout}
	if transport == "tls" {
		client.Net = "tcp-tls"
		client.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: endpoint.Hostname()}
	}
	response, _, err := client.ExchangeContext(ctx, request, address)
	return response, err
}

func exchangeRecursiveHTTPSForwarder(ctx context.Context, request *mdns.Msg, endpoint *url.URL) (*mdns.Msg, error) {
	packed, err := request.Pack()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, iterativeExchangeTimeout)
	defer cancel()
	client := &http.Client{Timeout: iterativeExchangeTimeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	var response *mdns.Msg
	policy := retry.DefaultPolicy()
	var wroteRequest atomic.Bool
	policy.Retryable = func(err error) bool { return !wroteRequest.Load() && retry.IsNetworkError(err) }
	err = retry.DoWithPolicy(ctx, policy, func() error {
		wroteRequest.Store(false)
		httpRequest, requestErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(packed))
		if requestErr != nil {
			return requestErr
		}
		httpRequest = httpRequest.WithContext(httptrace.WithClientTrace(httpRequest.Context(), &httptrace.ClientTrace{
			WroteRequest: func(httptrace.WroteRequestInfo) { wroteRequest.Store(true) },
		}))
		httpRequest.Header.Set("Accept", "application/dns-message")
		httpRequest.Header.Set("Content-Type", "application/dns-message")
		httpResponse, requestErr := client.Do(httpRequest)
		if requestErr != nil {
			return requestErr
		}
		defer func() { _ = httpResponse.Body.Close() }()
		statusErr := retry.HTTPError(httpResponse)
		if retry.IsRetryable(statusErr) {
			return statusErr
		}
		if httpResponse.StatusCode != http.StatusOK || !strings.HasPrefix(httpResponse.Header.Get("Content-Type"), "application/dns-message") {
			return fmt.Errorf("DNS-over-HTTPS returned an invalid response")
		}
		body, readErr := io.ReadAll(io.LimitReader(httpResponse.Body, 65536))
		if readErr != nil {
			return readErr
		}
		if len(body) > 65535 {
			return fmt.Errorf("DNS-over-HTTPS response exceeds DNS message size")
		}
		response = new(mdns.Msg)
		if unpackErr := response.Unpack(body); unpackErr != nil {
			response = nil
			return unpackErr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

func exchangeRecursiveQUICForwarder(ctx context.Context, request *mdns.Msg, endpoint *url.URL) (*mdns.Msg, error) {
	address := dnsForwarderAddress(endpoint, "quic")
	serverName := endpoint.Hostname()
	ctx, cancel := context.WithTimeout(ctx, iterativeExchangeTimeout)
	defer cancel()
	connection, err := quic.DialAddr(ctx, address, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = connection.CloseWithError(0, "") }()
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()
	packed, err := request.Pack()
	if err != nil {
		return nil, err
	}
	if len(packed) > 65535 {
		return nil, fmt.Errorf("DNS-over-QUIC message exceeds framing limit")
	}
	frame := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(frame, uint16(len(packed)))
	copy(frame[2:], packed)
	if _, err := stream.Write(frame); err != nil {
		return nil, err
	}
	var lengthBytes [2]byte
	if _, err := io.ReadFull(stream, lengthBytes[:]); err != nil {
		return nil, err
	}
	responseBytes := make([]byte, binary.BigEndian.Uint16(lengthBytes[:]))
	if _, err := io.ReadFull(stream, responseBytes); err != nil {
		return nil, err
	}
	response := new(mdns.Msg)
	if err := response.Unpack(responseBytes); err != nil {
		return nil, err
	}
	return response, nil
}

func dnsForwarderAddress(endpoint *url.URL, transport string) string {
	port := endpoint.Port()
	if port == "" {
		switch transport {
		case "tls", "quic":
			port = "853"
		case "https":
			port = "443"
		default:
			port = "53"
		}
	}
	if _, err := strconv.Atoi(port); err != nil {
		return ""
	}
	return net.JoinHostPort(endpoint.Hostname(), port)
}
