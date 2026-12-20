package startup

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestOrgDHCPRelayResolversRequireFreshOwnerAndInterfaceAssignments(t *testing.T) {
	ctx := context.Background()
	serverDB, usersDB, v4ScopeID, v6ScopeID := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDB.Close() }()

	serverID := netip.MustParseAddr("192.0.2.1")
	v4Resolver := newOrgDHCPv4RelayResolver(serverDB, usersDB, serverID, 3600)
	requestPacket, err := dhcpv4.EncapsulateRelayRequest(dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}, net.IPv4(192, 168, 10, 2), "relay-agent", v4ScopeID, "site-a", "eth0")
	if err != nil {
		t.Fatal(err)
	}
	request := dhcpv4.Request{Packet: requestPacket, PeerIP: net.ParseIP("203.0.113.10"), PeerPort: dhcpv4.DHCPServerPort}
	assignment, err := v4Resolver(ctx, request)
	if err != nil || assignment.OrgID != 1 || assignment.ScopeID != v4ScopeID || assignment.ServerIdentifier != serverID ||
		assignment.LeaseSeconds != 3600 || assignment.RelayAgentID != "relay-agent" || assignment.RelaySiteID != "site-a" || assignment.RelayInterface != "eth0" {
		t.Fatalf("authorized DHCPv4 relay assignment = %+v, %v", assignment, err)
	}
	missingServerID := newOrgDHCPv4RelayResolver(serverDB, usersDB, netip.Addr{}, 3600)
	if _, err := missingServerID(ctx, request); err == nil {
		t.Fatal("DHCPv4 relay resolver accepted a missing explicit advertised address")
	}
	wrongPeer := request
	wrongPeer.PeerIP = net.ParseIP("198.51.100.77")
	if _, err := v4Resolver(ctx, wrongPeer); err == nil {
		t.Fatal("DHCPv4 resolver accepted an unreported relay source")
	}
	wrongSitePacket, err := dhcpv4.EncapsulateRelayRequest(dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}, net.IPv4(192, 168, 10, 2), "relay-agent", v4ScopeID, "site-b", "eth0")
	if err != nil {
		t.Fatal(err)
	}
	wrongSite := request
	wrongSite.Packet = wrongSitePacket
	if _, err := v4Resolver(ctx, wrongSite); err == nil {
		t.Fatal("DHCPv4 resolver accepted a different site identity")
	}

	identity := dhcpv6.RelayInterfaceID{AgentID: "relay-agent", ScopeID: v6ScopeID, SiteID: "site-v6", InterfaceName: "eth1"}
	forward, err := dhcpv6.EncapsulateRelayForward(dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 7},
		netip.MustParseAddr("2001:db8:10::2"), netip.MustParseAddr("fe80::99"), identity)
	if err != nil {
		t.Fatal(err)
	}
	inner, chain, err := dhcpv6.UnwrapRelayForward(forward)
	if err != nil {
		t.Fatal(err)
	}
	serverAddress := netip.MustParseAddr("2001:db8:feed::1")
	v6Resolver := newOrgDHCPv6RelayResolverWithAddress(serverDB, usersDB, []byte{0, 3, 0x12, 0x34}, serverAddress, 3600)
	v6Request := dhcpv6.Request{
		Packet: inner, RelayChain: chain, PeerIP: netip.MustParseAddr("2001:db8:feed::10"), PeerPort: dhcpv6.ServerPort,
	}
	v6Assignment, err := v6Resolver(ctx, v6Request)
	if err != nil || v6Assignment.OrgID != 1 || v6Assignment.ScopeID != v6ScopeID ||
		v6Assignment.ServerAddress != serverAddress || v6Assignment.RelayAgentID != identity.AgentID ||
		v6Assignment.RelaySiteID != identity.SiteID || v6Assignment.RelayInterface != identity.InterfaceName {
		t.Fatalf("authorized DHCPv6 relay assignment = %+v, %v", v6Assignment, err)
	}
	wrongInterface := identity
	wrongInterface.InterfaceName = "eth9"
	wrongID, err := dhcpv6.EncodeRelayInterfaceID(wrongInterface)
	if err != nil {
		t.Fatal(err)
	}
	wrongChain := append([]dhcpv6.Packet(nil), chain...)
	wrongChain[0].Options[0].Data = wrongID
	v6Request.RelayChain = wrongChain
	if _, err := v6Resolver(ctx, v6Request); err == nil {
		t.Fatal("DHCPv6 resolver accepted an unassigned interface identity")
	}

	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`UPDATE agents SET last_seen_at = ? WHERE id = ?`, database.FormatTime(time.Now().UTC().Add(-2*time.Minute)), "relay-agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := v4Resolver(ctx, request); err == nil {
		t.Fatal("DHCPv4 resolver accepted a stale agent")
	}
}

func TestOrgDHCPv4RelayResolverAllocatesSharedLeaseForAuthorizedAgent(t *testing.T) {
	ctx := context.Background()
	serverDB, usersDB, scopeID, _ := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDB.Close() }()

	policy, err := service.New(service.Options{
		Store: store.New(usersDB), ServerDB: serverDB, Config: config.DefaultConfig(),
	})
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	resolver := newOrgDHCPv4RelayResolver(serverDB, usersDB, netip.MustParseAddr("192.0.2.1"), 3600)
	handler := policy.OrgDHCPv4PacketHandler(resolver)
	clientHardwareAddress := []byte{0, 1, 2, 3, 4, 5}
	requestFor := func(messageType byte, options map[byte][]byte) dhcpv4.Request {
		if options == nil {
			options = make(map[byte][]byte)
		}
		options[dhcpv4.OptionMessageType] = []byte{messageType}
		packet, err := dhcpv4.EncapsulateRelayRequest(dhcpv4.Packet{
			Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: clientHardwareAddress, Options: options,
		}, net.IPv4(192, 168, 10, 2), "relay-agent", scopeID, "site-a", "eth0")
		if err != nil {
			t.Fatalf("encapsulate DHCP relay request: %v", err)
		}
		return dhcpv4.Request{Packet: packet, PeerIP: net.ParseIP("203.0.113.10"), PeerPort: dhcpv4.DHCPServerPort}
	}

	offer, err := handler(ctx, requestFor(dhcpv4.MessageDiscover, nil))
	if err != nil || offer == nil {
		t.Fatalf("authorized relayed DHCPDISCOVER response = %#v, error %v", offer, err)
	}
	if messageType, err := offer.MessageType(); err != nil || messageType != dhcpv4.MessageOffer {
		t.Fatalf("authorized relayed DHCPDISCOVER message type = %d, error %v", messageType, err)
	}
	leases, total, err := store.New(usersDB).ListOrgDHCPLeases(ctx, 1, scopeID, "offered", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != "192.168.10.20" {
		t.Fatalf("persisted relay offer lease = %#v, total %d, error %v", leases, total, err)
	}

	request := requestFor(dhcpv4.MessageRequest, map[byte][]byte{
		dhcpv4.OptionRequestedAddress: append([]byte(nil), offer.YIAddr.To4()...),
		dhcpv4.OptionServerIdentifier: netip.MustParseAddr("192.0.2.1").AsSlice(),
	})
	ack, err := handler(ctx, request)
	if err != nil || ack == nil {
		t.Fatalf("authorized relayed DHCPREQUEST response = %#v, error %v", ack, err)
	}
	if messageType, err := ack.MessageType(); err != nil || messageType != dhcpv4.MessageAck || !ack.YIAddr.Equal(offer.YIAddr) {
		t.Fatalf("authorized relayed DHCPACK = %#v, error %v", ack, err)
	}
	leases, total, err = store.New(usersDB).ListOrgDHCPLeases(ctx, 1, scopeID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != "192.168.10.20" || leases[0].ClientIdentifier == "" {
		t.Fatalf("persisted relay ACK lease = %#v, total %d, error %v", leases, total, err)
	}
}

func newDHCPRelayResolverDatabases(t *testing.T) (*database.DB, *database.DB, int64, int64) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		_ = serverDB.Close()
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	usersDB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users")
	if err != nil {
		_ = serverDB.Close()
		t.Fatalf("Open users DB: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		_ = serverDB.Close()
		_ = usersDB.Close()
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO users (id,username,email,password_hash) VALUES (1,'relay-owner','relay@example.test','hash')`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO organizations (id,slug,name,owner_id) VALUES (1,'relay-org','Relay Org',1)`); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`INSERT INTO agents (id,name,scope,owner_id,token_id,status,ip_address,network_addresses,connected_at,last_seen_at)
		 VALUES ('relay-agent','Relay Agent','org','1',9,'online','203.0.113.10',?, ?, ?)`,
		`["192.168.10.2","2001:db8:10::2","2001:db8:feed::10","203.0.113.10"]`, database.FormatTime(now.Add(-time.Minute)), database.FormatTime(now)); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,scope,agent_id,org_id)
		 VALUES (9,'org',1,'relay-agent','relay-agent-hash','org_','agent','relay-agent',1)`); err != nil {
		t.Fatalf("insert agent token: %v", err)
	}
	v4Result, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO org_dhcp_scopes (org_id,family,subnet,pool_start,pool_end,relay)
		 VALUES (1,'ipv4','192.168.10.0/24','192.168.10.20','192.168.10.80',?)`,
		`{"assignments":[{"agent_id":"relay-agent","site_id":"site-a","interface_name":"eth0"}]}`)
	if err != nil {
		t.Fatalf("insert DHCPv4 scope: %v", err)
	}
	v4ScopeID, err := v4Result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	v6Result, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO org_dhcp_scopes (org_id,family,subnet,pool_start,pool_end,relay)
		 VALUES (1,'ipv6','2001:db8:10::/64','2001:db8:10::20','2001:db8:10::80',?)`,
		`{"assignments":[{"agent_id":"relay-agent","site_id":"site-v6","interface_name":"eth1"}]}`)
	if err != nil {
		t.Fatalf("insert DHCPv6 scope: %v", err)
	}
	v6ScopeID, err := v6Result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return serverDB, usersDB, v4ScopeID, v6ScopeID
}
