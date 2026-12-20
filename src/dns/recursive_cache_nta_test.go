package dns

import (
	"context"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestRecursiveCacheInvalidatesNTAZoneAndDescendantsOnly(t *testing.T) {
	cache := newRecursiveResponseCache()
	queries := []string{"example.", "www.example.", "other.example.net."}
	keys := make(map[string]*mdns.Msg, len(queries))
	for _, name := range queries {
		request := new(mdns.Msg)
		request.SetQuestion(name, mdns.TypeA)
		key, ok := recursiveCacheKey(request)
		if !ok {
			t.Fatalf("recursiveCacheKey(%q) was not cacheable", name)
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}}}
		cache.set(key, response, 60)
		keys[name] = request
	}
	cache.invalidateZones([]string{"example."})
	for _, name := range queries[:2] {
		key, _ := recursiveCacheKey(keys[name])
		if cache.get(key, keys[name]) != nil {
			t.Errorf("cached answer for %q survived NTA cache invalidation", name)
		}
	}
	key, _ := recursiveCacheKey(keys[queries[2]])
	if cache.get(key, keys[queries[2]]) == nil {
		t.Fatal("unrelated cached answer was removed")
	}
}

func TestRecursiveCacheSkipsActiveNegativeTrustAnchorAnswers(t *testing.T) {
	cache := newRecursiveResponseCache()
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)
	queries := 0
	resolver := func(_ context.Context, question *mdns.Msg) *mdns.Msg {
		queries++
		response := new(mdns.Msg)
		response.SetReply(question)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: question.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 2}}}
		return response
	}
	uncacheable := func(*mdns.Msg) bool { return false }
	for range 2 {
		if response := cache.resolve(context.Background(), request, resolver, uncacheable); response == nil {
			t.Fatal("uncached recursive resolution returned nil")
		}
	}
	if queries != 2 || len(cache.entries) != 0 {
		t.Fatalf("NTA cache behavior = resolver calls %d, cache entries %d; want 2, 0", queries, len(cache.entries))
	}
}
