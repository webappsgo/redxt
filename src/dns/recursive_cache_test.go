package dns

import (
	"context"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestRecursiveResponseCacheReusesAnswersAndAgesTTL(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	cache := newRecursiveResponseCache()
	cache.now = func() time.Time { return now }
	request := recursiveCacheRequest("www.example.", mdns.TypeA, 100)
	calls := 0
	resolver := func(_ context.Context, query *mdns.Msg) *mdns.Msg {
		calls++
		response := new(mdns.Msg)
		response.SetReply(query)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 10}}}
		return response
	}
	if response := cache.resolve(context.Background(), request, resolver); response.Answer[0].Header().Ttl != 60 {
		t.Fatalf("first response TTL = %d, want 60", response.Answer[0].Header().Ttl)
	}
	now = now.Add(17 * time.Second)
	request.Id = 200
	response := cache.resolve(context.Background(), request, resolver)
	if calls != 1 {
		t.Fatalf("resolver calls = %d, want one cached lookup", calls)
	}
	if response.Id != 200 || response.Answer[0].Header().Ttl != 43 {
		t.Fatalf("cached response ID/TTL = %d/%d, want 200/43", response.Id, response.Answer[0].Header().Ttl)
	}
	response.Answer[0].Header().Ttl = 1
	request.Id = 201
	if got := cache.resolve(context.Background(), request, resolver).Answer[0].Header().Ttl; got != 43 {
		t.Fatalf("mutating returned answer changed cached TTL to %d", got)
	}
}

func TestRecursiveResponseCacheSeparatesDNSSECAndDoesNotCacheFailures(t *testing.T) {
	cache := newRecursiveResponseCache()
	request := recursiveCacheRequest("www.example.", mdns.TypeA, 100)
	calls := 0
	resolver := func(_ context.Context, query *mdns.Msg) *mdns.Msg {
		calls++
		response := new(mdns.Msg)
		response.SetReply(query)
		if calls == 1 {
			response.Rcode = mdns.RcodeServerFailure
			return response
		}
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 10}}}
		return response
	}
	cache.resolve(context.Background(), request, resolver)
	cache.resolve(context.Background(), request, resolver)
	if calls != 2 {
		t.Fatalf("failure was cached; resolver calls = %d", calls)
	}
	request.SetEdns0(1232, true)
	cache.resolve(context.Background(), request, resolver)
	cache.resolve(context.Background(), request, resolver)
	if calls != 3 {
		t.Fatalf("DO response was not cached independently; resolver calls = %d", calls)
	}
}

func TestRecursiveResponseCacheHonorsNegativeTTLAndSkipsUncacheableQueries(t *testing.T) {
	request := recursiveCacheRequest("missing.example.", mdns.TypeA, 1)
	response := new(mdns.Msg)
	response.SetReply(request)
	response.Rcode = mdns.RcodeNameError
	response.Ns = []mdns.RR{&mdns.SOA{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 90}, Minttl: 30}}
	if ttl, ok := recursiveResponseTTL(response); !ok || ttl != 30 {
		t.Fatalf("negative cache TTL = (%d, %t), want (30, true)", ttl, ok)
	}
	response.Ns = nil
	if _, ok := recursiveResponseTTL(response); ok {
		t.Fatal("negative response without SOA was cacheable")
	}
	request.SetEdns0(1232, false)
	request.IsEdns0().Option = append(request.IsEdns0().Option, &mdns.EDNS0_SUBNET{Code: mdns.EDNS0SUBNET, Family: 1, SourceNetmask: 24})
	if _, ok := recursiveCacheKey(request); ok {
		t.Fatal("ECS query was cacheable")
	}
}

func TestRecursiveResponseCacheServesStaleAfterResolutionFailure(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	cache := newRecursiveResponseCache()
	cache.now = func() time.Time { return now }
	request := recursiveCacheRequest("www.example.", mdns.TypeA, 100)
	request.RecursionDesired = true
	request.SetEdns0(1232, true)
	calls := 0
	resolver := func(_ context.Context, query *mdns.Msg) *mdns.Msg {
		calls++
		response := new(mdns.Msg)
		response.SetReply(query)
		if calls == 1 {
			response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 10}, A: []byte{192, 0, 2, 10}}}
			return response
		}
		response.Rcode = mdns.RcodeServerFailure
		return response
	}
	cache.resolve(context.Background(), request, resolver)
	now = now.Add(11 * time.Second)
	request.Id = 200
	response := cache.resolve(context.Background(), request, resolver)
	if response.Rcode != mdns.RcodeSuccess || response.Id != 200 || len(response.Answer) != 1 || response.Answer[0].Header().Ttl != 30 {
		t.Fatalf("stale answer rcode/id/answer = %d/%d/%v", response.Rcode, response.Id, response.Answer)
	}
	if response.IsEdns0() == nil || !hasExtendedDNSError(response, mdns.ExtendedErrorCodeStaleAnswer) {
		t.Fatalf("stale answer omitted EDE 3: %v", response.IsEdns0())
	}
	request.Id++
	cache.resolve(context.Background(), request, resolver)
	if calls != 2 {
		t.Fatalf("resolver calls inside failure recheck window = %d, want 2", calls)
	}
	now = now.Add(recursiveFailureRecheck)
	cache.resolve(context.Background(), request, resolver)
	if calls != 3 {
		t.Fatalf("resolver calls after failure recheck window = %d, want 3", calls)
	}
}

func TestRecursiveResponseCacheServesStaleNXDOMAINAndExpiresStaleWindow(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	cache := newRecursiveResponseCache()
	cache.now = func() time.Time { return now }
	request := recursiveCacheRequest("missing.example.", mdns.TypeA, 100)
	request.RecursionDesired = true
	request.SetEdns0(1232, false)
	calls := 0
	resolver := func(_ context.Context, query *mdns.Msg) *mdns.Msg {
		calls++
		response := new(mdns.Msg)
		response.SetReply(query)
		if calls == 1 {
			response.Rcode = mdns.RcodeNameError
			response.Ns = []mdns.RR{&mdns.SOA{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 10}, Minttl: 10}}
			return response
		}
		response.Rcode = mdns.RcodeServerFailure
		return response
	}
	cache.resolve(context.Background(), request, resolver)
	now = now.Add(11 * time.Second)
	stale := cache.resolve(context.Background(), request, resolver)
	if stale.Rcode != mdns.RcodeNameError || stale.Ns[0].Header().Ttl != 30 ||
		!hasExtendedDNSError(stale, mdns.ExtendedErrorCodeStaleNXDOMAINAnswer) {
		t.Fatalf("stale NXDOMAIN rcode/authority/ede = %d/%v/%v", stale.Rcode, stale.Ns, stale.IsEdns0())
	}
	now = now.Add(maxRecursiveStaleAge)
	request.Id++
	expired := cache.resolve(context.Background(), request, resolver)
	if expired.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("expired stale response rcode = %d, want SERVFAIL", expired.Rcode)
	}
}

func TestRecursiveResponseCacheDoesNotMaskDNSSECBogusWithStaleData(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	cache := newRecursiveResponseCache()
	cache.now = func() time.Time { return now }
	request := recursiveCacheRequest("www.example.", mdns.TypeA, 100)
	request.RecursionDesired = true
	request.SetEdns0(1232, true)
	calls := 0
	resolver := func(_ context.Context, query *mdns.Msg) *mdns.Msg {
		calls++
		response := new(mdns.Msg)
		response.SetReply(query)
		if calls == 1 {
			response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 10}, A: []byte{192, 0, 2, 10}}}
			return response
		}
		response.Rcode = mdns.RcodeServerFailure
		response.SetEdns0(1232, true)
		response.IsEdns0().Option = append(response.IsEdns0().Option,
			&mdns.EDNS0_EDE{InfoCode: mdns.ExtendedErrorCodeDNSBogus, ExtraText: "DNSSEC validation failed"})
		return response
	}
	cache.resolve(context.Background(), request, resolver)
	now = now.Add(11 * time.Second)
	response := cache.resolve(context.Background(), request, resolver)
	if response.Rcode != mdns.RcodeServerFailure || !hasExtendedDNSError(response, mdns.ExtendedErrorCodeDNSBogus) {
		t.Fatalf("DNSSEC failure was masked by stale data: rcode=%d ede=%v", response.Rcode, response.IsEdns0())
	}
}

func hasExtendedDNSError(response *mdns.Msg, code uint16) bool {
	if response == nil || response.IsEdns0() == nil {
		return false
	}
	for _, option := range response.IsEdns0().Option {
		if ede, ok := option.(*mdns.EDNS0_EDE); ok && ede.InfoCode == code {
			return true
		}
	}
	return false
}

func TestRecursiveResponseCacheReturnsStaleBeforeRefreshCompletes(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	cache := newRecursiveResponseCache()
	cache.now = func() time.Time { return now }
	request := recursiveCacheRequest("www.example.", mdns.TypeA, 100)
	request.RecursionDesired = true
	request.SetEdns0(1232, false)
	first := true
	started := make(chan struct{})
	release := make(chan struct{})
	resolver := func(_ context.Context, query *mdns.Msg) *mdns.Msg {
		if first {
			first = false
			response := new(mdns.Msg)
			response.SetReply(query)
			response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 10}, A: []byte{192, 0, 2, 10}}}
			return response
		}
		close(started)
		<-release
		response := new(mdns.Msg)
		response.SetReply(query)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120}, A: []byte{192, 0, 2, 11}}}
		return response
	}
	cache.resolve(context.Background(), request, resolver)
	now = now.Add(11 * time.Second)
	response := cache.resolve(context.Background(), request, resolver)
	if response.Answer[0].Header().Ttl != recursiveStaleTTL {
		t.Fatalf("immediate stale TTL = %d, want %d", response.Answer[0].Header().Ttl, recursiveStaleTTL)
	}
	select {
	case <-started:
	default:
		t.Fatal("background refresh did not start")
	}
	close(release)
	deadline := time.After(time.Second)
	for {
		fresh := cache.get("www.example.|1|1|false|false", request)
		if fresh != nil && fresh.Answer[0].Header().Ttl == 120 {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("background refresh did not replace stale data: %v", fresh)
		case <-time.After(time.Millisecond):
		}
	}
}

func recursiveCacheRequest(name string, qtype uint16, id uint16) *mdns.Msg {
	request := new(mdns.Msg)
	request.SetQuestion(name, qtype)
	request.Id = id
	return request
}
