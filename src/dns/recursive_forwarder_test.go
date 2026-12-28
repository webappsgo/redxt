package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ameshkov/dnscrypt/v2"
	mdns "github.com/miekg/dns"
)

func TestRecursiveForwardersFailOverAndPrepareCDResponse(t *testing.T) {
	rootAddress := netip.MustParseAddr("198.41.0.4")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	resolver := newIterativeResolver(rootHints, func(context.Context, *mdns.Msg, netip.Addr) (*mdns.Msg, error) {
		return nil, errors.New("iterative lookup should not run")
	}, nil)
	resolver.forwarders = []UpstreamForwarder{
		{Endpoint: "udp://1.1.1.1:53", Transport: "udp"},
		{Endpoint: "udp://8.8.8.8:53", Transport: "udp"},
	}
	var attempted []string
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
		attempted = append(attempted, forwarder.Endpoint)
		if len(attempted) == 1 {
			return nil, errors.New("primary unavailable")
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "www.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 10}}}
		return response, nil
	}
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)
	request.Id = 4711
	request.RecursionDesired = true
	request.CheckingDisabled = true

	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil {
		t.Fatalf("ResolveMsg() error = %v", err)
	}
	if len(attempted) != 2 || attempted[0] != "udp://1.1.1.1:53" || attempted[1] != "udp://8.8.8.8:53" {
		t.Fatalf("forwarder attempts = %v, want primary then secondary", attempted)
	}
	if response.Id != request.Id || response.AuthenticatedData || !response.RecursionAvailable || response.Authoritative {
		t.Fatalf("forwarded response flags/id = %d/%t/%t/%t", response.Id, response.AuthenticatedData, response.RecursionAvailable, response.Authoritative)
	}
}

func TestRecursiveForwardersDoNotTrustUnsignedResponses(t *testing.T) {
	rootAddress := netip.MustParseAddr("198.41.0.4")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	resolver := newIterativeResolver(rootHints, func(context.Context, *mdns.Msg, netip.Addr) (*mdns.Msg, error) {
		return nil, errors.New("iterative fallback reached")
	}, nil)
	resolver.forwarders = []UpstreamForwarder{
		{Endpoint: "udp://1.1.1.1:53", Transport: "udp"},
		{Endpoint: "udp://8.8.8.8:53", Transport: "udp"},
	}
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, _ UpstreamForwarder) (*mdns.Msg, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "www.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{203, 0, 113, 7}}}
		return response, nil
	}
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)

	if response, err := resolver.ResolveMsg(context.Background(), request); err == nil || response != nil {
		t.Fatalf("unsigned upstream response was trusted: response=%v error=%v", response, err)
	}
}

func TestForwarderHealthProbeDemotesAndFailsBackAfterCooldown(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	resolver.forwarders = []UpstreamForwarder{
		{Endpoint: "udp://1.1.1.1:53", Transport: "udp"},
		{Endpoint: "udp://8.8.8.8:53", Transport: "udp"},
	}
	primaryHealthy := false
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
		if forwarder.Endpoint == "udp://1.1.1.1:53" && !primaryHealthy {
			return nil, errors.New("primary is unavailable")
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "a.root-servers.net."}}
		return response, nil
	}
	resolver.ProbeForwarders(context.Background())
	if got := resolver.forwarderCandidates(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("active forwarder after primary probe failure = %v, want secondary only", got)
	}
	resolver.forwarderHealthMu.Lock()
	resolver.forwarderHealth.failbackAfter = time.Now().Add(-time.Second)
	resolver.forwarderHealthMu.Unlock()
	primaryHealthy = true
	resolver.ProbeForwarders(context.Background())
	if got := resolver.forwarderCandidates(); len(got) != 2 || got[0] != 0 {
		t.Fatalf("forwarders after primary recovery probe = %v, want primary active", got)
	}
	if configured, healthy := resolver.ForwardersHealthy(); !configured || !healthy {
		t.Fatalf("ForwardersHealthy() after recovered primary = (%t, %t), want (true, true)", configured, healthy)
	}
}

func TestForwardersHealthyRequiresOneHealthyUpstreamPerConfiguredPair(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	if configured, healthy := resolver.ForwardersHealthy(); configured || healthy {
		t.Fatalf("ForwardersHealthy() without upstreams = (%t, %t), want (false, false)", configured, healthy)
	}
	resolver.forwarders = []UpstreamForwarder{
		{Endpoint: "udp://1.1.1.1:53", Transport: "udp"},
		{Endpoint: "udp://8.8.8.8:53", Transport: "udp"},
	}
	conditional := conditionalTestRule("domain", "internal.example")
	conditional.ID = 51
	if err := resolver.SetConditionalForwardRules([]ConditionalForwardRule{conditional}); err != nil {
		t.Fatalf("SetConditionalForwardRules: %v", err)
	}
	failedGroup := ClientGroupForwardRule{Name: "offline", ID: 52, MatchType: "subnet", MatchValue: "192.168.5.0/24", Enabled: true,
		Primary:   UpstreamForwarder{Endpoint: "udp://192.0.2.11:53", Transport: "udp"},
		Secondary: UpstreamForwarder{Endpoint: "udp://192.0.2.12:53", Transport: "udp"}}
	if err := resolver.SetClientGroupForwardRules([]ClientGroupForwardRule{failedGroup}); err != nil {
		t.Fatalf("SetClientGroupForwardRules: %v", err)
	}
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
		if forwarder.Endpoint == failedGroup.Primary.Endpoint || forwarder.Endpoint == failedGroup.Secondary.Endpoint {
			return nil, errors.New("upstream unavailable")
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "a.root-servers.net."}}
		return response, nil
	}
	resolver.ProbeForwarders(context.Background())
	if configured, healthy := resolver.ForwardersHealthy(); !configured || healthy {
		t.Fatalf("ForwardersHealthy() with an unavailable client-group pair = (%t, %t), want (true, false)", configured, healthy)
	}
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, _ UpstreamForwarder) (*mdns.Msg, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "a.root-servers.net."}}
		return response, nil
	}
	resolver.ProbeForwarders(context.Background())
	if configured, healthy := resolver.ForwardersHealthy(); !configured || !healthy {
		t.Fatalf("ForwardersHealthy() after all pairs recover = (%t, %t), want (true, true)", configured, healthy)
	}
}

func TestConfiguredPolicyForwardersHaveIndependentProbeAndFailoverState(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	resolver.forwarders = []UpstreamForwarder{
		{Endpoint: "udp://192.0.2.21:53", Transport: "udp"},
		{Endpoint: "udp://192.0.2.22:53", Transport: "udp"},
	}
	conditional := conditionalTestRule("domain", "internal.example")
	conditional.ID = 41
	group := ClientGroupForwardRule{Name: "office", ID: 42, MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: true,
		Primary:   UpstreamForwarder{Endpoint: "udp://192.0.2.11:53", Transport: "udp"},
		Secondary: UpstreamForwarder{Endpoint: "udp://192.0.2.12:53", Transport: "udp"}}
	if err := resolver.SetConditionalForwardRules([]ConditionalForwardRule{conditional}); err != nil {
		t.Fatalf("SetConditionalForwardRules: %v", err)
	}
	if err := resolver.SetClientGroupForwardRules([]ClientGroupForwardRule{group}); err != nil {
		t.Fatalf("SetClientGroupForwardRules: %v", err)
	}
	attempted := make(map[string]int)
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
		attempted[forwarder.Endpoint]++
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "a.root-servers.net."}}
		return response, nil
	}
	resolver.ProbeForwarders(context.Background())
	if len(attempted) != 6 {
		t.Fatalf("probed forwarder endpoints = %v, want default, conditional and client-group pairs", attempted)
	}

	now := time.Now()
	groupKey := clientGroupForwarderHealthKey(group)
	conditionalKey := conditionalForwarderHealthKey(conditional)
	resolver.recordPolicyForwarderFailure(groupKey, 2, 0, false, now)
	if got := resolver.policyForwarderCandidates(groupKey, 2); len(got) != 1 || got[0] != 1 {
		t.Fatalf("client-group pair after primary failure = %v, want secondary", got)
	}
	if got := resolver.policyForwarderCandidates(conditionalKey, 2); len(got) != 2 || got[0] != 0 {
		t.Fatalf("conditional pair changed after client-group failure = %v, want primary-first", got)
	}
	if got := resolver.forwarderCandidates(); len(got) != 2 || got[0] != 0 {
		t.Fatalf("default pair changed after policy failure = %v, want primary-first", got)
	}
	resolver.forwarderHealthMu.Lock()
	resolver.policyForwarderHealth[groupKey].failbackAfter = now.Add(-time.Second)
	resolver.forwarderHealthMu.Unlock()
	resolver.recordPolicyForwarderSuccess(groupKey, 2, 0, time.Millisecond, now)
	if got := resolver.policyForwarderCandidates(groupKey, 2); len(got) != 2 || got[0] != 0 {
		t.Fatalf("client-group pair after primary cooldown recovery = %v, want primary-first", got)
	}
}

func TestForwarderHealthDemotesAfterFailureStreakOrSustainedLatency(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply func(*IterativeResolver, time.Time)
	}{
		{
			name: "SERVFAIL streak",
			apply: func(resolver *IterativeResolver, now time.Time) {
				resolver.recordForwarderFailure(0, true, now)
				resolver.recordForwarderFailure(0, true, now.Add(time.Second))
			},
		},
		{
			name: "sustained latency",
			apply: func(resolver *IterativeResolver, now time.Time) {
				for index := 0; index < forwarderSlowProbeThreshold; index++ {
					resolver.recordForwarderSuccess(0, forwarderLatencyThreshold+time.Millisecond, now.Add(time.Duration(index)*30*time.Second))
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := newIterativeResolver(nil, nil, nil)
			resolver.forwarders = []UpstreamForwarder{{Endpoint: "udp://1.1.1.1:53"}, {Endpoint: "udp://8.8.8.8:53"}}
			test.apply(resolver, time.Now())
			if got := resolver.forwarderCandidates(); len(got) != 1 || got[0] != 1 {
				t.Fatalf("forwarder selection after %s = %v, want secondary only", test.name, got)
			}
		})
	}
}

func TestForwarderFailbackWaitsForCooldownAndHealthyLatency(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	resolver.forwarders = []UpstreamForwarder{{Endpoint: "udp://1.1.1.1:53"}, {Endpoint: "udp://8.8.8.8:53"}}
	resolver.forwarderCandidates()
	now := time.Now()
	resolver.forwarderHealth.active = 1
	resolver.forwarderHealth.failbackAfter = now.Add(-time.Second)
	for index := 0; index < forwarderSlowProbeThreshold; index++ {
		resolver.recordForwarderSuccess(0, forwarderLatencyThreshold+time.Millisecond, now.Add(time.Duration(index)*time.Second))
	}
	if got := resolver.forwarderCandidates(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("forwarder selection after slow primary retry = %v, want secondary only", got)
	}
	resolver.forwarderHealthMu.Lock()
	failbackAfter := resolver.forwarderHealth.failbackAfter
	resolver.forwarderHealthMu.Unlock()
	if !failbackAfter.After(now) {
		t.Fatalf("slow primary retry cooldown = %v, want a new cooldown after %v", failbackAfter, now)
	}
	resolver.recordForwarderFailure(0, false, failbackAfter.Add(time.Second))
	resolver.forwarderHealthMu.Lock()
	failureCooldown := resolver.forwarderHealth.failbackAfter
	resolver.forwarderHealthMu.Unlock()
	if !failureCooldown.After(failbackAfter) {
		t.Fatalf("failed primary retry cooldown = %v, want a new cooldown after %v", failureCooldown, failbackAfter)
	}
	resolver.recordForwarderSuccess(0, time.Millisecond, failureCooldown.Add(time.Second))
	if got := resolver.forwarderCandidates(); len(got) != 2 || got[0] != 0 {
		t.Fatalf("forwarder selection after healthy cooldown retry = %v, want primary active", got)
	}
}

func TestForwarderProbeResponseRequiresMatchingRootNSAnswer(t *testing.T) {
	request := new(mdns.Msg)
	request.SetQuestion(".", mdns.TypeNS)
	request.Id = 17
	response := new(mdns.Msg)
	response.SetReply(request)
	response.Answer = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "a.root-servers.net."}}
	if !forwarderProbeResponseMatches(request, response) {
		t.Fatal("forwarder health probe rejected a matching root NS answer")
	}
	wrongQuestion := response.Copy()
	wrongQuestion.Question[0].Name = "example."
	if forwarderProbeResponseMatches(request, wrongQuestion) {
		t.Fatal("forwarder health probe accepted a response for a different question")
	}
}

func TestForwarderHealthSnapshotUsesStableRolesAndLatestObservation(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	resolver.forwarders = []UpstreamForwarder{
		{Endpoint: "sdns://stamp-secret", Transport: "DNSCRYPT"},
		{Endpoint: "https://dns.example/dns-query", Transport: "HTTPS"},
	}
	checkedAt := time.Unix(1730000000, 0)
	resolver.recordForwarderSuccess(0, 125*time.Millisecond, checkedAt)
	resolver.recordForwarderFailure(1, false, checkedAt.Add(30*time.Second))

	health := resolver.ForwarderHealth()
	if len(health) != 2 {
		t.Fatalf("ForwarderHealth() returned %d entries, want 2", len(health))
	}
	if health[0].Name != "primary" || health[0].Transport != "dnscrypt" || !health[0].Healthy || !health[0].Active ||
		health[0].LatencySeconds != 0.125 || health[0].LastCheckUnixSeconds != 1730000000 {
		t.Fatalf("primary forwarder health = %+v", health[0])
	}
	if health[1].Name != "secondary" || health[1].Transport != "https" || health[1].Healthy || health[1].Active ||
		health[1].LastCheckUnixSeconds != 1730000030 {
		t.Fatalf("secondary forwarder health = %+v", health[1])
	}
}

func TestDNSForwarderAddressUsesTransportDefaultPorts(t *testing.T) {
	tests := []struct {
		endpoint  string
		transport string
		want      string
	}{
		{endpoint: "udp://1.1.1.1", transport: "udp", want: "1.1.1.1:53"},
		{endpoint: "tls://dns.google", transport: "tls", want: "dns.google:853"},
		{endpoint: "quic://dns.google", transport: "quic", want: "dns.google:853"},
		{endpoint: "https://dns.google/dns-query", transport: "https", want: "dns.google:443"},
	}
	for _, test := range tests {
		t.Run(test.transport, func(t *testing.T) {
			endpoint, err := url.Parse(test.endpoint)
			if err != nil {
				t.Fatal(err)
			}
			if got := dnsForwarderAddress(endpoint, test.transport); got != test.want {
				t.Fatalf("dnsForwarderAddress() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDNSOverHTTPSRetriesOnlyTransientStatuses(t *testing.T) {
	request := new(mdns.Msg)
	request.SetQuestion("retry.example.test.", mdns.TypeA)
	request.Id = 9401
	t.Run("does not retry 503 after request delivery", func(t *testing.T) {
		attempts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
				t.Errorf("request method/content type = %s/%q", r.Method, r.Header.Get("Content-Type"))
			}
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("read DNS request: %v", err)
			}
			w.Header().Set("Retry-After", "0")
			http.Error(w, "temporary", http.StatusServiceUnavailable)
		}))
		defer server.Close()
		endpoint, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exchangeRecursiveHTTPSForwarder(context.Background(), request, endpoint); err == nil {
			t.Fatal("exchangeRecursiveHTTPSForwarder succeeded after HTTP 503")
		}
		if attempts != 1 {
			t.Fatalf("attempt count = %d, want 1", attempts)
		}
	})

	t.Run("does not retry 500", func(t *testing.T) {
		attempts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			http.Error(w, "internal", http.StatusInternalServerError)
		}))
		defer server.Close()
		endpoint, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exchangeRecursiveHTTPSForwarder(context.Background(), request, endpoint); err == nil {
			t.Fatal("exchangeRecursiveHTTPSForwarder succeeded after HTTP 500")
		}
		if attempts != 1 {
			t.Fatalf("attempt count = %d, want 1", attempts)
		}
	})
}

func TestDNSCryptForwarderUsesAuthenticatedStampAndEncryptedQuery(t *testing.T) {
	stamp, shutdown := startDNSCryptForwarderTestServer(t, 1252, 1)
	t.Cleanup(shutdown)
	request := new(mdns.Msg)
	request.SetQuestion("dnscrypt.example.", mdns.TypeA)
	request.Id = 942
	response, err := exchangeRecursiveForwarder(context.Background(), request, UpstreamForwarder{
		Endpoint: stamp, Transport: "dnscrypt",
	})
	if err != nil {
		t.Fatalf("DNSCrypt upstream exchange: %v", err)
	}
	if response.Id != request.Id || len(response.Answer) != 1 {
		t.Fatalf("DNSCrypt response ID/answer count = %d/%d", response.Id, len(response.Answer))
	}
	answer, ok := response.Answer[0].(*mdns.A)
	if !ok || !answer.A.Equal(net.ParseIP("192.0.2.44")) {
		t.Fatalf("DNSCrypt response answer = %v, want 192.0.2.44", response.Answer[0])
	}
}

func TestDNSCryptForwarderRetriesTruncatedUDPResponseOverTCP(t *testing.T) {
	stamp, shutdown := startDNSCryptForwarderTestServer(t, 512, 24)
	t.Cleanup(shutdown)
	request := new(mdns.Msg)
	request.SetQuestion("dnscrypt.example.", mdns.TypeTXT)
	request.Id = 943
	response, err := exchangeRecursiveForwarder(context.Background(), request, UpstreamForwarder{
		Endpoint: stamp, Transport: "dnscrypt",
	})
	if err != nil {
		t.Fatalf("DNSCrypt upstream TCP fallback: %v", err)
	}
	if response.Truncated || len(response.Answer) != 24 {
		t.Fatalf("DNSCrypt TCP response truncated=%t answers=%d, want complete 24-record response", response.Truncated, len(response.Answer))
	}
}

func startDNSCryptForwarderTestServer(t *testing.T, udpSize, txtAnswers int) (stamp string, shutdown func()) {
	t.Helper()
	config, err := dnscrypt.GenerateResolverConfig("dnscrypt.example.test", nil)
	if err != nil {
		t.Fatalf("generate DNSCrypt resolver config: %v", err)
	}
	certificate, err := config.CreateCert()
	if err != nil {
		t.Fatalf("create DNSCrypt resolver certificate: %v", err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen DNSCrypt UDP: %v", err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		_ = udp.Close()
		t.Fatalf("listen DNSCrypt TCP: %v", err)
	}
	resolverStamp, err := config.CreateStamp(net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		_ = tcp.Close()
		_ = udp.Close()
		t.Fatalf("create DNSCrypt resolver stamp: %v", err)
	}
	server := &dnscrypt.Server{ProviderName: config.ProviderName, ResolverCert: certificate,
		UDPSize: udpSize, Handler: dnscryptForwarderTestHandler{txtAnswers: txtAnswers}}
	done := make(chan error, 2)
	go func() { done <- server.ServeUDP(udp) }()
	go func() { done <- server.ServeTCP(tcp) }()
	return resolverStamp.String(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Errorf("shut down DNSCrypt test server: %v", err)
		}
		_ = udp.Close()
		_ = tcp.Close()
		for range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("DNSCrypt test server stopped with an error: %v", err)
				}
			case <-ctx.Done():
				t.Error("DNSCrypt test server did not stop")
				return
			}
		}
	}
}

type dnscryptForwarderTestHandler struct {
	txtAnswers int
}

func (h dnscryptForwarderTestHandler) ServeDNS(writer dnscrypt.ResponseWriter, request *mdns.Msg) error {
	response := new(mdns.Msg)
	response.SetReply(request)
	if request.Question[0].Qtype == mdns.TypeA {
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.44")}}
	} else {
		for index := 0; index < h.txtAnswers; index++ {
			response.Answer = append(response.Answer, &mdns.TXT{Hdr: mdns.RR_Header{Name: request.Question[0].Name,
				Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 180)}})
		}
	}
	return writer.WriteMsg(response)
}
