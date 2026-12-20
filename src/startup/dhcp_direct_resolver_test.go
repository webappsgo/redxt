package startup

import (
	"context"
	"database/sql"
	"net"
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestOrgDHCPScopeResolversSelectDirectBindingsByNodeInterfaceAndDestination(t *testing.T) {
	ctx := context.Background()
	serverDB, usersDB, v4ScopeID, v6ScopeID := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDB.Close() }()
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET server_assignments = ? WHERE id = ?`,
		`[{"node_id":"node-a","site_id":"site-v4","interface_name":"eth0","server_address":"192.168.10.1"}]`, v4ScopeID); err != nil {
		t.Fatalf("assign DHCPv4 scope: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET server_assignments = ? WHERE id = ?`,
		`[{"node_id":"node-a","site_id":"site-v6","interface_name":"eth1","server_address":"2001:db8:10::1"}]`, v6ScopeID); err != nil {
		t.Fatalf("assign DHCPv6 scope: %v", err)
	}
	var storedV4Assignments []byte
	if err := database.QueryRowContext(ctx, usersDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&storedV4Assignments)
	}, `SELECT server_assignments FROM org_dhcp_scopes WHERE id = ?`, v4ScopeID); err != nil {
		t.Fatalf("read direct DHCPv4 assignments: %v", err)
	}
	storedBindings, err := parseDHCPDirectAssignments(storedV4Assignments, "ipv4", "192.168.10.0/24", 1, v4ScopeID)
	if err != nil || len(storedBindings) != 1 {
		t.Fatalf("parse stored direct DHCPv4 binding %s = %+v, %v", storedV4Assignments, storedBindings, err)
	}
	lookup := func(index int) (net.Interface, []net.Addr, error) {
		switch index {
		case 42:
			return net.Interface{Index: 42, Name: "eth0", Flags: net.FlagUp}, []net.Addr{
				&net.IPNet{IP: net.ParseIP("192.168.10.1"), Mask: net.CIDRMask(24, 32)},
			}, nil
		case 43:
			return net.Interface{Index: 43, Name: "eth1", Flags: net.FlagUp}, []net.Addr{
				&net.IPNet{IP: net.ParseIP("2001:db8:10::1"), Mask: net.CIDRMask(64, 128)},
			}, nil
		default:
			return net.Interface{}, nil, net.ErrClosed
		}
	}
	defaultV4Resolver := newOrgDHCPv4ScopeResolver(serverDB, usersDB, "node-a", netip.Addr{}, 1800)
	if _, err := defaultV4Resolver(ctx, dhcpv4.Request{
		PeerIP: net.IPv4zero, PeerPort: dhcpv4.DHCPClientPort, DestinationIP: net.IPv4bcast, InterfaceIndex: 1 << 30,
	}); err == nil {
		t.Fatal("default DHCPv4 resolver accepted a nonexistent receiving interface")
	}
	defaultV6Resolver := newOrgDHCPv6ScopeResolver(serverDB, usersDB, "node-a", []byte{0, 3, 0x12, 0x34}, 2400)
	if _, err := defaultV6Resolver(ctx, dhcpv6.Request{
		PeerIP: netip.MustParseAddr("fe80::2"), PeerPort: dhcpv6.ClientPort,
		DestinationIP: netip.MustParseAddr("ff02::1:2"), InterfaceIndex: 1 << 30,
	}); err == nil {
		t.Fatal("default DHCPv6 resolver accepted a nonexistent receiving interface")
	}
	bindings, err := parseDHCPDirectAssignments([]byte(`[{"node_id":"node-a","site_id":"site-v4","interface_name":"eth0","server_address":"192.168.10.1"}]`), "ipv4", "192.168.10.0/24", 1, v4ScopeID)
	if err != nil || len(bindings) != 1 {
		t.Fatalf("parse direct DHCPv4 binding = %+v, %v", bindings, err)
	}
	_, v4InterfaceAddresses, err := lookup(42)
	if err != nil || !dhcpAddressAssigned(v4InterfaceAddresses, bindings[0].serverAddress) ||
		!directDHCPv4DestinationMatches(netip.MustParseAddr("255.255.255.255"), bindings[0]) {
		t.Fatalf("direct DHCPv4 interface/destination match failed: addresses=%v binding=%+v error=%v", v4InterfaceAddresses, bindings[0], err)
	}
	v4Resolver := newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, "node-a", netip.Addr{}, 1800, lookup)
	v4Request := dhcpv4.Request{
		Packet: dhcpv4.Packet{Op: dhcpv4.BOOTPRequest,
			Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}}},
		PeerIP: net.IPv4zero, PeerPort: dhcpv4.DHCPClientPort,
		DestinationIP: net.IPv4bcast, InterfaceIndex: 42,
	}
	v4Assignment, err := v4Resolver(ctx, v4Request)
	if err != nil || v4Assignment.ScopeID != v4ScopeID || v4Assignment.OrgID != 1 ||
		v4Assignment.ServerIdentifier != netip.MustParseAddr("192.168.10.1") || v4Assignment.LeaseSeconds != 1800 {
		t.Fatalf("direct DHCPv4 assignment = %+v, %v", v4Assignment, err)
	}
	offSubnetPeer := v4Request
	offSubnetPeer.PeerIP = net.ParseIP("192.0.2.33")
	if _, err := v4Resolver(ctx, offSubnetPeer); err == nil {
		t.Fatal("direct DHCPv4 resolver accepted a client source outside the assigned subnet")
	}
	wrongV4Interface := v4Request
	wrongV4Interface.InterfaceIndex = 43
	if _, err := v4Resolver(ctx, wrongV4Interface); err == nil {
		t.Fatal("direct DHCPv4 resolver accepted a different interface")
	}
	wrongV4AddressLookup := func(index int) (net.Interface, []net.Addr, error) {
		iface, addresses, lookupErr := lookup(index)
		if index == 42 {
			addresses = []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.10.2"), Mask: net.CIDRMask(24, 32)}}
		}
		return iface, addresses, lookupErr
	}
	wrongV4AddressResolver := newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, "node-a", netip.Addr{}, 1800, wrongV4AddressLookup)
	if _, err := wrongV4AddressResolver(ctx, v4Request); err == nil {
		t.Fatal("direct DHCPv4 resolver accepted a server address absent from the assigned interface")
	}
	wrongV4Destination := v4Request
	wrongV4Destination.DestinationIP = net.ParseIP("192.0.2.1")
	if _, err := v4Resolver(ctx, wrongV4Destination); err == nil {
		t.Fatal("direct DHCPv4 resolver accepted an unassigned destination")
	}
	wrongV4Node := newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, "node-b", netip.Addr{}, 1800, lookup)
	if _, err := wrongV4Node(ctx, v4Request); err == nil {
		t.Fatal("direct DHCPv4 resolver accepted another node's binding")
	}

	v6Resolver := newOrgDHCPv6ScopeResolverWithLookup(serverDB, usersDB, "node-a", []byte{0, 3, 0x12, 0x34}, 2400, lookup)
	v6Request := dhcpv6.Request{
		Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 17},
		PeerIP: netip.MustParseAddr("fe80::2"), PeerPort: dhcpv6.ClientPort,
		DestinationIP: netip.MustParseAddr("ff02::1:2"), InterfaceIndex: 43,
	}
	v6Assignment, err := v6Resolver(ctx, v6Request)
	if err != nil || v6Assignment.ScopeID != v6ScopeID || v6Assignment.OrgID != 1 ||
		v6Assignment.ServerAddress != netip.MustParseAddr("2001:db8:10::1") || v6Assignment.LeaseSeconds != 2400 {
		t.Fatalf("direct DHCPv6 assignment = %+v, %v", v6Assignment, err)
	}
	wrongV6Interface := v6Request
	wrongV6Interface.InterfaceIndex = 42
	if _, err := v6Resolver(ctx, wrongV6Interface); err == nil {
		t.Fatal("direct DHCPv6 resolver accepted a different interface")
	}
	wrongV6AddressLookup := func(index int) (net.Interface, []net.Addr, error) {
		iface, addresses, lookupErr := lookup(index)
		if index == 43 {
			addresses = []net.Addr{&net.IPNet{IP: net.ParseIP("2001:db8:10::2"), Mask: net.CIDRMask(64, 128)}}
		}
		return iface, addresses, lookupErr
	}
	wrongV6AddressResolver := newOrgDHCPv6ScopeResolverWithLookup(serverDB, usersDB, "node-a", []byte{0, 3, 0x12, 0x34}, 2400, wrongV6AddressLookup)
	if _, err := wrongV6AddressResolver(ctx, v6Request); err == nil {
		t.Fatal("direct DHCPv6 resolver accepted a server address absent from the assigned interface")
	}
	wrongV6Destination := v6Request
	wrongV6Destination.DestinationIP = netip.MustParseAddr("ff02::1")
	if _, err := v6Resolver(ctx, wrongV6Destination); err == nil {
		t.Fatal("direct DHCPv6 resolver accepted an unrelated multicast destination")
	}
}

func TestDirectDHCPScopesWithOverlappingPrefixesRemainSiteBound(t *testing.T) {
	ctx := context.Background()
	serverDB, usersDB, firstScopeID, _ := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDB.Close() }()
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET server_assignments = ? WHERE id = ?`,
		`[{"node_id":"node-a","site_id":"remote-a","interface_name":"eth0","server_address":"192.168.10.1"}]`, firstScopeID); err != nil {
		t.Fatalf("assign first site scope: %v", err)
	}
	result, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO org_dhcp_scopes (org_id,family,subnet,pool_start,pool_end,server_assignments)
		 VALUES (1,'ipv4','192.168.10.0/24','192.168.10.20','192.168.10.80',?)`,
		`[{"node_id":"node-b","site_id":"remote-b","interface_name":"eth0","server_address":"192.168.10.1"}]`)
	if err != nil {
		t.Fatalf("insert second site scope: %v", err)
	}
	secondScopeID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read second scope ID: %v", err)
	}
	lookup := func(index int) (net.Interface, []net.Addr, error) {
		if index != 42 {
			return net.Interface{}, nil, net.ErrClosed
		}
		return net.Interface{Index: index, Name: "eth0", Flags: net.FlagUp}, []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.10.1"), Mask: net.CIDRMask(24, 32)},
		}, nil
	}
	request := dhcpv4.Request{
		Packet: dhcpv4.Packet{Op: dhcpv4.BOOTPRequest,
			Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}}},
		PeerIP: net.IPv4zero, PeerPort: dhcpv4.DHCPClientPort,
		DestinationIP: net.IPv4bcast, InterfaceIndex: 42,
	}
	for _, test := range []struct {
		nodeID string
		wantID int64
	}{{nodeID: "node-a", wantID: firstScopeID}, {nodeID: "node-b", wantID: secondScopeID}} {
		resolver := newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, test.nodeID, netip.Addr{}, 1800, lookup)
		assignment, err := resolver(ctx, request)
		if err != nil || assignment.ScopeID != test.wantID || assignment.ServerIdentifier != netip.MustParseAddr("192.168.10.1") {
			t.Errorf("node %s resolved overlapping subnet to scope %d (want %d), assignment=%+v err=%v",
				test.nodeID, assignment.ScopeID, test.wantID, assignment, err)
		}
	}
}
