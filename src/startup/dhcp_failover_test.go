package startup

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestClusterDHCPv4RespondersShareOfferAndHonorSelectedServer(t *testing.T) {
	ctx := context.Background()
	serverDB, usersDB, scopeID, _ := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDB.Close() }()
	usersDBB, err := database.Open(config.Database{Type: database.DriverSQLite}, filepath.Dir(usersDB.Path()), database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("open second shared users database handle: %v", err)
	}
	defer func() { _ = usersDBB.Close() }()
	assignments := `[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.168.10.1"},{"node_id":"node-b","site_id":"site-a","interface_name":"eth0","server_address":"192.168.10.2"}]`
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET server_assignments = ? WHERE id = ?`, assignments, scopeID); err != nil {
		t.Fatalf("assign DHCPv4 scope to cluster responders: %v", err)
	}

	lookupFor := func(address string) dhcpInterfaceLookup {
		return func(index int) (net.Interface, []net.Addr, error) {
			if index != 42 {
				return net.Interface{}, nil, net.ErrClosed
			}
			return net.Interface{Index: index, Name: "eth0", Flags: net.FlagUp}, []net.Addr{
				&net.IPNet{IP: net.ParseIP(address), Mask: net.CIDRMask(24, 32)},
			}, nil
		}
	}
	resolverA := newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, "node-a", netipAddrV4("192.168.10.1"), 1800, lookupFor("192.168.10.1"))
	resolverB := newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, "node-b", netipAddrV4("192.168.10.2"), 1800, lookupFor("192.168.10.2"))
	policyA, err := service.New(service.Options{Store: store.New(usersDB), ServerDB: serverDB, Config: config.DefaultConfig()})
	if err != nil {
		t.Fatalf("create node-a DHCP policy service: %v", err)
	}
	policyB, err := service.New(service.Options{Store: store.New(usersDBB), ServerDB: serverDB, Config: config.DefaultConfig()})
	if err != nil {
		t.Fatalf("create node-b DHCP policy service: %v", err)
	}
	handlerA := policyA.OrgDHCPv4PacketHandler(resolverA)
	handlerB := policyB.OrgDHCPv4PacketHandler(resolverB)
	discover := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: []byte{2, 4, 6, 8, 10, 12},
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}, PeerIP: net.IPv4zero, PeerPort: dhcpv4.DHCPClientPort, DestinationIP: net.IPv4bcast, InterfaceIndex: 42}
	type result struct {
		node     string
		response *dhcpv4.Packet
		err      error
	}
	results := make(chan result, 2)
	go func() {
		response, err := handlerA(ctx, discover)
		results <- result{node: "node-a", response: response, err: err}
	}()
	go func() {
		response, err := handlerB(ctx, discover)
		results <- result{node: "node-b", response: response, err: err}
	}()
	offers := make(map[string]*dhcpv4.Packet, 2)
	for range 2 {
		got := <-results
		if got.err != nil || got.response == nil {
			t.Fatalf("%s DHCPDISCOVER response = %#v, %v", got.node, got.response, got.err)
		}
		offers[got.node] = got.response
	}
	if string(offers["node-a"].YIAddr.To4()) != string(offers["node-b"].YIAddr.To4()) {
		t.Fatalf("cluster responders offered different addresses: node-a=%s node-b=%s", offers["node-a"].YIAddr, offers["node-b"].YIAddr)
	}
	for node, expected := range map[string]string{"node-a": "192.168.10.1", "node-b": "192.168.10.2"} {
		if got := net.IP(offers[node].Options[dhcpv4.OptionServerIdentifier]).String(); got != expected {
			t.Errorf("%s Server Identifier = %s, want %s", node, got, expected)
		}
	}

	request := discover
	request.Packet.Options = map[byte][]byte{
		dhcpv4.OptionMessageType:      {dhcpv4.MessageRequest},
		dhcpv4.OptionRequestedAddress: offers["node-b"].YIAddr.To4(),
		dhcpv4.OptionServerIdentifier: net.ParseIP("192.168.10.2").To4(),
	}
	if response, err := handlerA(ctx, request); err != nil || response != nil {
		t.Fatalf("non-selected node DHCPREQUEST response = %#v, %v; want ignored", response, err)
	}
	ack, err := handlerB(ctx, request)
	if err != nil || ack == nil {
		t.Fatalf("selected node DHCPREQUEST response = %#v, %v", ack, err)
	}
	if messageType, err := ack.MessageType(); err != nil || messageType != dhcpv4.MessageAck {
		t.Fatalf("selected node response type = %d, %v; want DHCPACK", messageType, err)
	}
	leases, total, err := store.New(usersDB).ListOrgDHCPLeases(ctx, 1, scopeID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != offers["node-a"].YIAddr.String() {
		t.Fatalf("shared active lease = %#v, total=%d, error=%v", leases, total, err)
	}
}

func TestClusterDHCPv4LiveListenerLeaseSurvivesNodeFailover(t *testing.T) {
	if os.Getenv("REDXT_TEST_DHCP_LIVE_NETWORK") != "1" {
		t.Skip("requires isolated-network opt-in because it sends DHCP broadcasts")
	}
	ctx := context.Background()
	serverDB, usersDBA, scopeID, _ := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDBA.Close() }()
	usersDBB, err := database.Open(config.Database{Type: database.DriverSQLite}, filepath.Dir(usersDBA.Path()), database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("open node-b users database handle: %v", err)
	}
	defer func() { _ = usersDBB.Close() }()

	iface, subnet, serverAddress, poolAddress := liveDHCPv4Interface(t)
	serverAddressText, poolAddressText := serverAddress.String(), poolAddress.String()
	assignments := `[{"node_id":"node-a","site_id":"test-site","interface_name":"` + iface.Name + `","server_address":"` + serverAddressText + `"},{"node_id":"node-b","site_id":"test-site","interface_name":"` + iface.Name + `","server_address":"` + serverAddressText + `"}]`
	if _, err := database.ExecContext(ctx, usersDBA, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET subnet = ?, pool_start = ?, pool_end = ?, server_assignments = ? WHERE id = ?`,
		subnet.String(), poolAddressText, poolAddressText, assignments, scopeID); err != nil {
		t.Fatalf("configure shared DHCP failover scope: %v", err)
	}

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(poolAddress.AsSlice()), Port: dhcpv4.DHCPClientPort})
	if err != nil {
		t.Skipf("bind isolated DHCP client port: %v", err)
	}
	defer func() { _ = client.Close() }()
	diagnostics := make(chan string, 8)

	startNode := func(nodeID string, usersDB *database.DB) (*net.UDPConn, *dhcpv4.Service) {
		listener, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(serverAddress.AsSlice()), Port: 0})
		if listenErr != nil {
			t.Fatalf("bind %s DHCPv4 listener on %s: %v", nodeID, serverAddress, listenErr)
		}
		policy, policyErr := service.New(service.Options{Store: store.New(usersDB), ServerDB: serverDB, Config: config.DefaultConfig()})
		if policyErr != nil {
			_ = listener.Close()
			t.Fatalf("create %s DHCP policy service: %v", nodeID, policyErr)
		}
		resolver := newOrgDHCPv4ScopeResolver(serverDB, usersDB, nodeID, netip.Addr{}, 1800)
		observingResolver := func(ctx context.Context, request dhcpv4.Request) (service.OrgDHCPv4Assignment, error) {
			assignment, resolveErr := resolver(ctx, request)
			select {
			case diagnostics <- fmt.Sprintf("%s peer=%s:%d local=%s destination=%s interface=%d assignment=%+v error=%v",
				nodeID, request.PeerIP, request.PeerPort, request.LocalIP, request.DestinationIP, request.InterfaceIndex, assignment, resolveErr):
			default:
			}
			return assignment, resolveErr
		}
		handler := policy.OrgDHCPv4PacketHandler(observingResolver)
		observingHandler := func(ctx context.Context, request dhcpv4.Request) (*dhcpv4.Packet, error) {
			response, handlerErr := handler(ctx, request)
			select {
			case diagnostics <- fmt.Sprintf("%s response=%+v error=%v", nodeID, response, handlerErr):
			default:
			}
			return response, handlerErr
		}
		running, startErr := dhcpv4.Start(ctx, listener, &dhcpv4.Server{
			Handler: observingHandler,
			OnError: func(serverErr error) { t.Errorf("%s DHCPv4 server error: %v", nodeID, serverErr) },
		})
		if startErr != nil {
			_ = listener.Close()
			t.Fatalf("start %s DHCPv4 listener: %v", nodeID, startErr)
		}
		t.Cleanup(func() {
			if shutdownErr := running.Shutdown(); shutdownErr != nil {
				t.Errorf("stop %s DHCPv4 listener: %v", nodeID, shutdownErr)
			}
		})
		return listener, running
	}

	clientExchange := func(listener *net.UDPConn, messageType byte, options map[byte][]byte) dhcpv4.Packet {
		packet := dhcpv4.Packet{
			Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, XID: 0xdecafbad,
			CHAddr: []byte{2, 4, 6, 8, 10, 12}, Options: options,
		}
		packet.Options[dhcpv4.OptionMessageType] = []byte{messageType}
		wire, marshalErr := dhcpv4.MarshalPacket(packet)
		if marshalErr != nil {
			t.Fatalf("encode DHCPv4 message type %d: %v", messageType, marshalErr)
		}
		if _, writeErr := client.WriteToUDP(wire, listener.LocalAddr().(*net.UDPAddr)); writeErr != nil {
			t.Fatalf("send DHCPv4 message type %d: %v", messageType, writeErr)
		}
		if deadlineErr := client.SetReadDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
			t.Fatalf("set DHCPv4 response deadline: %v", deadlineErr)
		}
		buffer := make([]byte, 1500)
		length, _, readErr := client.ReadFromUDP(buffer)
		if readErr != nil {
			observed := make([]string, 0, len(diagnostics))
			for {
				select {
				case detail := <-diagnostics:
					observed = append(observed, detail)
				default:
					t.Fatalf("receive DHCPv4 response to message type %d: %v; diagnostics: %v", messageType, readErr, observed)
				}
			}
		}
		response, parseErr := dhcpv4.ParsePacket(buffer[:length])
		if parseErr != nil {
			t.Fatalf("parse DHCPv4 response to message type %d: %v", messageType, parseErr)
		}
		return response
	}

	listenerA, serviceA := startNode("node-a", usersDBA)
	offerA := clientExchange(listenerA, dhcpv4.MessageDiscover, map[byte][]byte{})
	if messageType, err := offerA.MessageType(); err != nil || messageType != dhcpv4.MessageOffer {
		t.Fatalf("node-a DHCP response type = %d, %v; want DHCPOFFER", messageType, err)
	}
	serverID := append([]byte(nil), offerA.Options[dhcpv4.OptionServerIdentifier]...)
	if !net.IP(serverID).Equal(net.IP(serverAddress.AsSlice())) {
		t.Fatalf("node-a Server Identifier = %s, want %s", net.IP(serverID), serverAddress)
	}
	ackA := clientExchange(listenerA, dhcpv4.MessageRequest, map[byte][]byte{
		dhcpv4.OptionRequestedAddress: offerA.YIAddr.To4(),
		dhcpv4.OptionServerIdentifier: serverID,
	})
	if messageType, err := ackA.MessageType(); err != nil || messageType != dhcpv4.MessageAck {
		t.Fatalf("node-a DHCP response type = %d, %v; want DHCPACK", messageType, err)
	}
	if err := serviceA.Shutdown(); err != nil {
		t.Fatalf("stop node-a DHCPv4 listener for failover: %v", err)
	}
	assignments = `[{"node_id":"node-b","site_id":"test-site","interface_name":"` + iface.Name + `","server_address":"` + serverAddressText + `"}]`
	if _, err := database.ExecContext(ctx, usersDBB, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET server_assignments = ? WHERE id = ?`, assignments, scopeID); err != nil {
		t.Fatalf("transfer DHCP scope assignment to node-b: %v", err)
	}
	listenerB, _ := startNode("node-b", usersDBB)
	offerB := clientExchange(listenerB, dhcpv4.MessageDiscover, map[byte][]byte{})
	if messageType, err := offerB.MessageType(); err != nil || messageType != dhcpv4.MessageOffer {
		t.Fatalf("node-b DHCP response type = %d, %v; want DHCPOFFER", messageType, err)
	}
	if !offerB.YIAddr.Equal(offerA.YIAddr) {
		t.Fatalf("node-b offered %s after failover, want existing lease %s", offerB.YIAddr, offerA.YIAddr)
	}
	ackB := clientExchange(listenerB, dhcpv4.MessageRequest, map[byte][]byte{
		dhcpv4.OptionRequestedAddress: offerB.YIAddr.To4(),
		dhcpv4.OptionServerIdentifier: offerB.Options[dhcpv4.OptionServerIdentifier],
	})
	if messageType, err := ackB.MessageType(); err != nil || messageType != dhcpv4.MessageAck {
		t.Fatalf("node-b DHCP response type = %d, %v; want DHCPACK", messageType, err)
	}
	leases, total, err := store.New(usersDBB).ListOrgDHCPLeases(ctx, 1, scopeID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != offerA.YIAddr.String() {
		t.Fatalf("shared active lease after live failover = %#v, total=%d, error=%v", leases, total, err)
	}
}

func TestClusterDHCPv6LiveListenerLeaseSurvivesNodeFailover(t *testing.T) {
	if os.Getenv("REDXT_TEST_DHCP_LIVE_NETWORK") != "1" {
		t.Skip("requires isolated-network opt-in because it sends DHCPv6 multicast")
	}
	ctx := context.Background()
	serverDB, usersDBA, _, scopeID := newDHCPRelayResolverDatabases(t)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDBA.Close() }()
	usersDBB, err := database.Open(config.Database{Type: database.DriverSQLite}, filepath.Dir(usersDBA.Path()), database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("open node-b users database handle: %v", err)
	}
	defer func() { _ = usersDBB.Close() }()

	iface, subnet, serverAddress, poolAddress, clientAddress := liveDHCPv6Interface(t)
	serverAddressText, poolAddressText := serverAddress.String(), poolAddress.String()
	assignments := `[{"node_id":"node-a","site_id":"test-v6","interface_name":"` + iface.Name + `","server_address":"` + serverAddressText + `"},{"node_id":"node-b","site_id":"test-v6","interface_name":"` + iface.Name + `","server_address":"` + serverAddressText + `"}]`
	if _, err := database.ExecContext(ctx, usersDBA, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET family = 'ipv6', subnet = ?, pool_start = ?, pool_end = ?, server_assignments = ? WHERE id = ?`,
		subnet.String(), poolAddressText, poolAddressText, assignments, scopeID); err != nil {
		t.Fatalf("configure shared DHCPv6 failover scope: %v", err)
	}

	client, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IP(clientAddress.AsSlice()), Port: dhcpv6.ClientPort, Zone: iface.Name})
	if err != nil {
		t.Skipf("bind isolated DHCPv6 client port: %v", err)
	}
	defer func() { _ = client.Close() }()
	clientDUID := []byte{0, 3, 0x12, 0x34}
	serverDUID := []byte{0, 3, 0x56, 0x78}
	const iaid = 0x01020304
	clientIA, err := dhcpv6.MarshalIdentityAssociation(dhcpv6.IdentityAssociation{IAID: iaid})
	if err != nil {
		t.Fatalf("encode client IA_NA: %v", err)
	}
	startNode := func(nodeID string, usersDB *database.DB) (*net.UDPConn, *dhcpv6.Service) {
		listener, listenErr := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0})
		if listenErr != nil {
			t.Fatalf("bind %s DHCPv6 listener: %v", nodeID, listenErr)
		}
		policy, policyErr := service.New(service.Options{Store: store.New(usersDB), ServerDB: serverDB, Config: config.DefaultConfig()})
		if policyErr != nil {
			_ = listener.Close()
			t.Fatalf("create %s DHCPv6 policy service: %v", nodeID, policyErr)
		}
		resolver := newOrgDHCPv6ScopeResolverWithServerAddress(
			serverDB, usersDB, nodeID, serverDUID, serverAddress, 1800)
		running, startErr := dhcpv6.Start(ctx, listener, &dhcpv6.Server{
			Handler: policy.OrgDHCPv6PacketHandler(resolver),
			OnError: func(serverErr error) { t.Errorf("%s DHCPv6 server error: %v", nodeID, serverErr) },
		})
		if startErr != nil {
			_ = listener.Close()
			t.Fatalf("start %s DHCPv6 listener: %v", nodeID, startErr)
		}
		t.Cleanup(func() {
			if shutdownErr := running.Shutdown(); shutdownErr != nil {
				t.Errorf("stop %s DHCPv6 listener: %v", nodeID, shutdownErr)
			}
		})
		return listener, running
	}
	clientExchange := func(listener *net.UDPConn, request dhcpv6.Packet, wantType byte) dhcpv6.Packet {
		wire, marshalErr := dhcpv6.MarshalPacket(request)
		if marshalErr != nil {
			t.Fatalf("encode DHCPv6 message type %d: %v", request.MessageType, marshalErr)
		}
		port := listener.LocalAddr().(*net.UDPAddr).Port
		group := &net.UDPAddr{IP: net.ParseIP("ff02::1:2"), Port: port, Zone: iface.Name}
		if _, writeErr := client.WriteToUDP(wire, group); writeErr != nil {
			t.Fatalf("send DHCPv6 message type %d: %v", request.MessageType, writeErr)
		}
		if deadlineErr := client.SetReadDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
			t.Fatalf("set DHCPv6 response deadline: %v", deadlineErr)
		}
		buffer := make([]byte, dhcpv6.MaxUDPPayload)
		length, _, readErr := client.ReadFromUDP(buffer)
		if readErr != nil {
			t.Fatalf("receive DHCPv6 response to message type %d: %v", request.MessageType, readErr)
		}
		response, parseErr := dhcpv6.ParsePacket(buffer[:length])
		if parseErr != nil || response.MessageType != wantType {
			t.Fatalf("DHCPv6 response to message type %d = %#v, %v; want type %d", request.MessageType, response, parseErr, wantType)
		}
		return response
	}
	clientMessage := func(messageType byte, transactionID uint32, serverIdentifier []byte) dhcpv6.Packet {
		options := []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionIANA, Data: clientIA},
		}
		if serverIdentifier != nil {
			options = append(options, dhcpv6.Option{Code: dhcpv6.OptionServerID, Data: serverIdentifier})
		}
		return dhcpv6.Packet{MessageType: messageType, TransactionID: transactionID, Options: options}
	}
	leasedAddress := func(packet dhcpv6.Packet) netip.Addr {
		for _, option := range packet.Options {
			if option.Code != dhcpv6.OptionIANA {
				continue
			}
			association, parseErr := dhcpv6.ParseIdentityAssociation(option.Data)
			if parseErr != nil || association.IAID != iaid {
				t.Fatalf("parse response IA_NA: %+v, %v", association, parseErr)
			}
			for _, nested := range association.Options {
				if nested.Code == dhcpv6.OptionIAAddress {
					address, addressErr := dhcpv6.ParseIAAddress(nested.Data)
					if addressErr != nil {
						t.Fatalf("parse response IAADDR: %v", addressErr)
					}
					return address.Address
				}
			}
		}
		t.Fatal("DHCPv6 response did not contain an IAADDR")
		return netip.Addr{}
	}

	listenerA, serviceA := startNode("node-a", usersDBA)
	advertiseA := clientExchange(listenerA, clientMessage(dhcpv6.MessageSolicit, 0x102030, nil), dhcpv6.MessageAdvertise)
	if got := leasedAddress(advertiseA); got != poolAddress {
		t.Fatalf("node-a advertised %s, want %s", got, poolAddress)
	}
	serverID := append([]byte(nil), mustDHCPv6DUID(t, advertiseA, dhcpv6.OptionServerID)...)
	replyA := clientExchange(listenerA, clientMessage(dhcpv6.MessageRequest, 0x102031, serverID), dhcpv6.MessageReply)
	if got := leasedAddress(replyA); got != poolAddress {
		t.Fatalf("node-a assigned %s, want %s", got, poolAddress)
	}
	if err := serviceA.Shutdown(); err != nil {
		t.Fatalf("stop node-a DHCPv6 listener for failover: %v", err)
	}
	assignments = `[{"node_id":"node-b","site_id":"test-v6","interface_name":"` + iface.Name + `","server_address":"` + serverAddressText + `"}]`
	if _, err := database.ExecContext(ctx, usersDBB, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET server_assignments = ? WHERE id = ?`, assignments, scopeID); err != nil {
		t.Fatalf("transfer DHCPv6 scope assignment to node-b: %v", err)
	}
	listenerB, _ := startNode("node-b", usersDBB)
	advertiseB := clientExchange(listenerB, clientMessage(dhcpv6.MessageSolicit, 0x102032, nil), dhcpv6.MessageAdvertise)
	if got := leasedAddress(advertiseB); got != poolAddress {
		t.Fatalf("node-b advertised %s after failover, want existing lease %s", got, poolAddress)
	}
	serverID = append(serverID[:0], mustDHCPv6DUID(t, advertiseB, dhcpv6.OptionServerID)...)
	replyB := clientExchange(listenerB, clientMessage(dhcpv6.MessageRequest, 0x102033, serverID), dhcpv6.MessageReply)
	if got := leasedAddress(replyB); got != poolAddress {
		t.Fatalf("node-b assigned %s after failover, want existing lease %s", got, poolAddress)
	}
	leases, total, err := store.New(usersDBB).ListOrgDHCPLeases(ctx, 1, scopeID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != poolAddress.String() {
		t.Fatalf("shared active DHCPv6 lease after live failover = %#v, total=%d, error=%v", leases, total, err)
	}
}

func liveDHCPv6Interface(t *testing.T) (net.Interface, netip.Prefix, netip.Addr, netip.Addr, netip.Addr) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list network interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, addressErr := iface.Addrs()
		if addressErr != nil {
			continue
		}
		var serverAddress, linkLocal netip.Addr
		var subnet netip.Prefix
		for _, address := range addresses {
			ipNet, ok := address.(*net.IPNet)
			if !ok || ipNet.IP.To4() != nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP.To16())
			prefix, prefixErr := netip.ParsePrefix(ipNet.String())
			if !ok || prefixErr != nil {
				continue
			}
			if ip.IsLinkLocalUnicast() {
				linkLocal = ip.WithZone(iface.Name)
				continue
			}
			if !ip.IsGlobalUnicast() || ip.IsUnspecified() || ip.IsMulticast() || prefix.Bits() > 126 ||
				!usableDHCPScopeAddress(prefix.Masked(), ip) {
				continue
			}
			serverAddress, subnet = ip, prefix.Masked()
		}
		if serverAddress.IsValid() && linkLocal.IsValid() {
			poolAddress := subnet.Masked().Addr().Next()
			for subnet.Contains(poolAddress) && (poolAddress == serverAddress || !usableDHCPScopeAddress(subnet, poolAddress)) {
				poolAddress = poolAddress.Next()
			}
			if subnet.Contains(poolAddress) {
				return iface, subnet, serverAddress, poolAddress, linkLocal
			}
		}
	}
	t.Skip("live DHCPv6 failover requires an active multicast IPv6 interface with global and link-local addresses")
	return net.Interface{}, netip.Prefix{}, netip.Addr{}, netip.Addr{}, netip.Addr{}
}

func mustDHCPv6DUID(t *testing.T, packet dhcpv6.Packet, optionCode uint16) []byte {
	t.Helper()
	duid, err := packet.DUID(optionCode)
	if err != nil {
		t.Fatalf("read DHCPv6 DUID option %d: %v", optionCode, err)
	}
	return duid
}

func liveDHCPv4Interface(t *testing.T) (net.Interface, netip.Prefix, netip.Addr, netip.Addr) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list network interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, addressErr := iface.Addrs()
		if addressErr != nil {
			continue
		}
		var serverAddress netip.Addr
		var serverPrefix netip.Prefix
		for _, address := range addresses {
			ipNet, ok := address.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue
			}
			addressIP, ok := netip.AddrFromSlice(ipNet.IP.To4())
			prefix, prefixErr := netip.ParsePrefix(ipNet.String())
			if !ok || prefixErr != nil || prefix.Bits() > 30 || !addressIP.IsGlobalUnicast() ||
				addressIP.IsLinkLocalUnicast() || !usableDHCPScopeAddress(prefix.Masked(), addressIP) {
				continue
			}
			if !serverAddress.IsValid() {
				serverAddress, serverPrefix = addressIP, prefix.Masked()
				continue
			}
			if prefix.Masked() == serverPrefix && addressIP != serverAddress {
				return iface, serverPrefix, serverAddress, addressIP
			}
		}
	}
	t.Skip("live DHCP failover requires an active non-loopback IPv4 interface with two addresses in one subnet")
	return net.Interface{}, netip.Prefix{}, netip.Addr{}, netip.Addr{}
}

func netipAddrV4(value string) netip.Addr {
	return netip.MustParseAddr(value)
}
