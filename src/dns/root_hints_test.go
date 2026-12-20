package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestParseRootHintsUsesAllRootServersAndAddresses(t *testing.T) {
	servers, err := ParseRootHints([]byte(builtinRootHints))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 13 {
		t.Fatalf("got %d root servers, want 13", len(servers))
	}
	for i, server := range servers {
		if len(server.Addresses) < 2 {
			t.Errorf("%s has %d addresses, want IPv4 and IPv6", server.Name, len(server.Addresses))
		}
		if i > 0 && servers[i-1].Name >= server.Name {
			t.Errorf("root servers are not sorted: %q before %q", servers[i-1].Name, server.Name)
		}
	}
}

func TestParseRootHintsRejectsIncompleteOrInvalidData(t *testing.T) {
	tests := map[string][]byte{
		"empty":        nil,
		"missing root": []byte(". 3600000 NS A.ROOT-SERVERS.NET.\nA.ROOT-SERVERS.NET. 3600000 A 198.41.0.4\n"),
		"invalid rr":   []byte(builtinRootHints + "not a valid record\n"),
		"bad target":   []byte(". 3600000 NS attacker.example.\n"),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRootHints(data); !errors.Is(err, ErrInvalidRootHints) {
				t.Fatalf("ParseRootHints error = %v, want ErrInvalidRootHints", err)
			}
		})
	}
}

func TestRootHintsManagerKeepsLastGoodSetOnFailedRefresh(t *testing.T) {
	manager := NewRootHintsManager()
	manager.exchange = func(context.Context, *mdns.Msg, netip.Addr) (*mdns.Msg, error) {
		return nil, errors.New("network unavailable")
	}
	before := manager.Servers()
	if err := manager.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh succeeded without a root response")
	}
	after := manager.Servers()
	if len(before) != 13 || len(after) != len(before) || after[0].Name != before[0].Name {
		t.Fatalf("failed refresh changed last-good root hints: before=%v after=%v", before, after)
	}
}

func TestRootHintsManagerPublishesValidatedRefreshAndCopiesResults(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	nsResponse, keyResponse, anchors := rootPrimingTestResponses(t, now)
	manager := NewRootHintsManager()
	manager.anchors = anchors
	manager.now = func() time.Time { return now }
	_, rootAnchors, rootRecords := signedTestRootZone(t, now)
	var err error
	manager.rootZone, err = validateRootZone(rootRecords, rootAnchors, now)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	manager.exchange = func(_ context.Context, request *mdns.Msg, _ netip.Addr) (*mdns.Msg, error) {
		calls++
		if request.Question[0].Qtype == mdns.TypeNS {
			return nsResponse.Copy(), nil
		}
		return keyResponse.Copy(), nil
	}
	if err := manager.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := manager.RefreshIfDue(context.Background()); err != nil {
		t.Fatalf("not-due refresh returned error: %v", err)
	}
	if calls != 2 {
		t.Fatalf("root priming made %d exchanges, want NS and DNSKEY once", calls)
	}
	servers := manager.Servers()
	servers[0].Name = "changed."
	servers[0].Addresses[0] = netip.MustParseAddr("192.0.2.1")
	if got := manager.Servers()[0]; got.Name == "changed." || got.Addresses[0] == netip.MustParseAddr("192.0.2.1") {
		t.Fatal("Servers exposed mutable internal state")
	}
}

func TestRootHintsManagerRejectsBogusPrimedNSAndRetainsLastGood(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	nsResponse, keyResponse, anchors := rootPrimingTestResponses(t, now)
	nsResponse.Answer[0].(*mdns.NS).Ns = "attacker.example."
	manager := NewRootHintsManager()
	manager.anchors = anchors
	manager.now = func() time.Time { return now }
	manager.exchange = func(_ context.Context, request *mdns.Msg, _ netip.Addr) (*mdns.Msg, error) {
		if request.Question[0].Qtype == mdns.TypeNS {
			return nsResponse.Copy(), nil
		}
		return keyResponse.Copy(), nil
	}
	before := manager.Servers()
	if err := manager.Refresh(context.Background()); err == nil {
		t.Fatal("priming accepted a root NS set with an invalid signature")
	}
	after := manager.Servers()
	if len(after) != len(before) || after[0].Name != before[0].Name || after[0].Addresses[0] != before[0].Addresses[0] {
		t.Fatal("bogus priming replaced the last usable hints")
	}
}

func rootPrimingTestResponses(t *testing.T, now time.Time) (*mdns.Msg, *mdns.Msg, []*mdns.DS) {
	t.Helper()
	key, signer := dnssecValidationKey(t, ".")
	key.Hdr.Ttl = 3600
	keyRRset := []mdns.RR{key}
	keySignature := dnssecValidationSignature(t, signer, key, keyRRset, now.Add(-time.Minute), now.Add(time.Hour))
	keyResponse := new(mdns.Msg)
	keyResponse.SetReply(query(".", mdns.TypeDNSKEY))
	keyResponse.Authoritative = true
	keyResponse.Answer = append(keyResponse.Answer, keyRRset...)
	keyResponse.Answer = append(keyResponse.Answer, keySignature)

	servers, err := ParseRootHints([]byte(builtinRootHints))
	if err != nil {
		t.Fatal(err)
	}
	nsRecords := make([]mdns.RR, 0, len(servers))
	nsResponse := new(mdns.Msg)
	nsResponse.SetReply(query(".", mdns.TypeNS))
	nsResponse.Authoritative = true
	for _, server := range servers {
		record, parseErr := mdns.NewRR(fmt.Sprintf(". 3600000 IN NS %s", server.Name))
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		nsRecords = append(nsRecords, record)
		nsResponse.Answer = append(nsResponse.Answer, record)
		for _, address := range server.Addresses {
			header := mdns.RR_Header{Name: server.Name, Class: mdns.ClassINET, Ttl: 3600000}
			if address.Is4() {
				header.Rrtype = mdns.TypeA
				nsResponse.Extra = append(nsResponse.Extra, &mdns.A{Hdr: header, A: net.ParseIP(address.String()).To4()})
			} else {
				header.Rrtype = mdns.TypeAAAA
				nsResponse.Extra = append(nsResponse.Extra, &mdns.AAAA{Hdr: header, AAAA: net.ParseIP(address.String())})
			}
		}
	}
	nsSignature := dnssecValidationSignature(t, signer, key, nsRecords, now.Add(-time.Minute), now.Add(time.Hour))
	nsResponse.Answer = append(nsResponse.Answer, nsSignature)
	return nsResponse, keyResponse, []*mdns.DS{key.ToDS(mdns.SHA256)}
}
