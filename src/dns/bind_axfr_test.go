package dns

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestFetchBINDAXFRReturnsValidatedZoneRecords(t *testing.T) {
	port := reserveDo53Port(t)
	const keyName = "migration.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("migration key material"))
	server := testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120,
		RData: "192.0.2.40", Healthy: true,
	})
	server.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == "example.com.", nil
	})
	provider := NewDynamicTSIGProvider(func(gotName string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connection, err := net.DialTimeout("tcp", endpoint, 2*time.Second)
	if err != nil {
		t.Fatalf("connect to test BIND server: %v", err)
	}
	records, err := fetchBINDAXFROnConnection(ctx, endpoint, "example.com.", keyName, mdns.HmacSHA256, secret, true, connection)
	if err != nil {
		t.Fatalf("FetchBINDAXFR: %v", err)
	}
	if len(records) != 3 || records[0].Header().Rrtype != mdns.TypeSOA || records[2].Header().Rrtype != mdns.TypeSOA || records[1].Header().Rrtype != mdns.TypeA {
		t.Fatalf("AXFR records = %v, want SOA, A, SOA", records)
	}
}

func TestValidBINDTargetAddressesEnforcesMigrationPolicy(t *testing.T) {
	tests := []struct {
		name      string
		addresses []net.IP
		allow     bool
		wantValid bool
	}{
		{name: "public", addresses: []net.IP{net.ParseIP("1.1.1.1")}, wantValid: true},
		{name: "private default denied", addresses: []net.IP{net.ParseIP("192.168.4.10")}},
		{name: "private opt in", addresses: []net.IP{net.ParseIP("192.168.4.10")}, allow: true, wantValid: true},
		{name: "mixed answer denied", addresses: []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("192.168.4.10")}, allow: true},
		{name: "loopback always denied", addresses: []net.IP{net.ParseIP("127.0.0.1")}, allow: true},
		{name: "metadata always denied", addresses: []net.IP{net.ParseIP("169.254.169.254")}, allow: true},
		{name: "carrier grade NAT denied", addresses: []net.IP{net.ParseIP("100.64.0.1")}, allow: true},
		{name: "this network denied", addresses: []net.IP{net.ParseIP("0.0.0.1")}, allow: true},
		{name: "reserved IPv4 denied", addresses: []net.IP{net.ParseIP("240.0.0.1")}, allow: true},
		{name: "documentation address denied", addresses: []net.IP{net.ParseIP("192.0.2.1")}, allow: true},
		{name: "IPv6 site local denied by default", addresses: []net.IP{net.ParseIP("fec0::1")}},
		{name: "IPv6 site local denied with private opt in", addresses: []net.IP{net.ParseIP("fec0::1")}, allow: true},
		{name: "IPv6 benchmarking denied", addresses: []net.IP{net.ParseIP("2001:2::1")}, allow: true},
		{name: "deprecated IPv6 ORCHID denied", addresses: []net.IP{net.ParseIP("2001:10::1")}, allow: true},
		{name: "IPv6 documentation denied", addresses: []net.IP{net.ParseIP("3fff::1")}, allow: true},
		{name: "IPv6 discard-only denied", addresses: []net.IP{net.ParseIP("100::1")}, allow: true},
		{name: "NAT64 private destination denied by default", addresses: []net.IP{net.ParseIP("64:ff9b::c0a8:4a01")}},
		{name: "NAT64 loopback destination always denied", addresses: []net.IP{net.ParseIP("64:ff9b::7f00:1")}, allow: true},
		{name: "NAT64 private destination opt in", addresses: []net.IP{net.ParseIP("64:ff9b::c0a8:4a01")}, allow: true, wantValid: true},
		{name: "NAT64 public destination allowed", addresses: []net.IP{net.ParseIP("64:ff9b::101:101")}, wantValid: true},
		{name: "globally reachable protocol exception allowed", addresses: []net.IP{net.ParseIP("2001:3::1")}, allow: true, wantValid: true},
		{name: "globally reachable IPv4 protocol exception allowed", addresses: []net.IP{net.ParseIP("192.0.0.9")}, allow: true, wantValid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validBINDTargetAddresses(test.addresses, test.allow); got != test.wantValid {
				t.Fatalf("validBINDTargetAddresses() = %v, want %v", got, test.wantValid)
			}
		})
	}
}

func TestFetchBINDAXFRRejectsMixedResolvedAddressesBeforeDialing(t *testing.T) {
	lookups, dials := 0, 0
	_, err := fetchBINDAXFRWithNetwork(context.Background(), "migration.example.test:5353", "example.com", "", "", "",
		BINDAXFROptions{AllowPrivateTargets: true},
		func(context.Context, string, string) ([]net.IP, error) {
			lookups++
			return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("192.168.1.10")}, nil
		},
		func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, errors.New("dial must not run for mixed DNS answers")
		},
	)
	if err == nil || lookups != 1 || dials != 0 {
		t.Fatalf("migration result: err=%v lookups=%d dials=%d; want rejected mixed answer after one lookup and before dialing", err, lookups, dials)
	}
}

func TestFetchBINDAXFRDialsOnlyResolvedAddressesWithoutResolvingAgain(t *testing.T) {
	lookups := 0
	var targets []string
	_, err := fetchBINDAXFRWithNetwork(context.Background(), "migration.example.test:5353", "example.com", "", "", "",
		BINDAXFROptions{},
		func(_ context.Context, network, host string) ([]net.IP, error) {
			lookups++
			if network != "ip" || host != "migration.example.test" {
				t.Fatalf("lookup(%q, %q), want the migration hostname once", network, host)
			}
			return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}, nil
		},
		func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" {
				t.Fatalf("dial network = %q, want tcp", network)
			}
			targets = append(targets, address)
			return nil, errors.New("test dial failure")
		},
	)
	if err == nil || lookups != 1 || !reflect.DeepEqual(targets, []string{"1.1.1.1:5353", "8.8.8.8:5353"}) {
		t.Fatalf("migration result: err=%v lookups=%d targets=%v", err, lookups, targets)
	}
}

func TestFetchBINDAXFRRejectsPrivateTargetsWithoutOperatorOptIn(t *testing.T) {
	endpoint := net.JoinHostPort("127.0.0.1", "53")
	if _, err := FetchBINDAXFR(context.Background(), endpoint, "example.com", "", "", ""); err == nil {
		t.Fatal("FetchBINDAXFR connected to a loopback address without operator opt-in")
	}
}

func TestFetchBINDAXFRRejectsInvalidRequest(t *testing.T) {
	for _, test := range []struct {
		name, endpoint, zone, keyName, algorithm, secret string
	}{
		{name: "missing endpoint", zone: "example.com"},
		{name: "invalid zone", endpoint: "127.0.0.1:53", zone: "bad..name"},
		{name: "partial TSIG", endpoint: "127.0.0.1:53", zone: "example.com", keyName: "key.example."},
		{name: "invalid TSIG algorithm", endpoint: "127.0.0.1:53", zone: "example.com", keyName: "key.example.", algorithm: "hmac-sha256.", secret: "not-base64"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := FetchBINDAXFR(context.Background(), test.endpoint, test.zone, test.keyName, test.algorithm, test.secret); err == nil {
				t.Fatal("FetchBINDAXFR accepted an invalid request")
			}
		})
	}
}
