package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/startup"
)

func TestAgentRelayAppliesSignedAssignmentAndContinuesLeaseAcrossPrimaryFailover(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv4Interface(t)
	prefix := netip.MustParsePrefix(iface.Subnet)
	if prefix.Bits() > 30 {
		t.Skipf("interface subnet %s is too small for a DHCP pool", prefix)
	}
	poolStart, poolEnd, ok := dhcpRelayTestPool(prefix, interfaceAddress)
	if !ok {
		t.Skipf("interface subnet %s has no usable test DHCP pool", prefix)
	}

	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverDB, usersDBA, scopeID := openDHCPRelayTestDatabases(t, dir, iface, interfaceAddress, prefix, poolStart, poolEnd)
	defer func() { _ = serverDB.Close() }()
	defer func() { _ = usersDBA.Close() }()
	usersDBB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("open responder B users database: %v", err)
	}
	defer func() { _ = usersDBB.Close() }()

	serverID := netip.MustParseAddr("192.0.2.1")
	resolverA := startup.NewOrgDHCPv4RelayResolver(serverDB, usersDBA, serverID, 3600)
	resolverB := startup.NewOrgDHCPv4RelayResolver(serverDB, usersDBB, serverID, 3600)
	policyA, err := service.New(service.Options{Store: store.New(usersDBA), ServerDB: serverDB, Config: config.DefaultConfig()})
	if err != nil {
		t.Fatalf("create responder A policy: %v", err)
	}
	policyB, err := service.New(service.Options{Store: store.New(usersDBB), ServerDB: serverDB, Config: config.DefaultConfig()})
	if err != nil {
		t.Fatalf("create responder B policy: %v", err)
	}
	primaryA := listenDHCPRelayTestPrimary(t, "127.0.0.1")
	primaryB := listenDHCPRelayTestPrimary(t, "127.0.0.2")
	handlerA := policyA.OrgDHCPv4PacketHandler(resolverA)
	serverA, err := dhcpv4.Start(ctx, primaryA, &dhcpv4.Server{
		Handler: func(ctx context.Context, request dhcpv4.Request) (*dhcpv4.Packet, error) {
			t.Logf("responder A received DHCP packet from %s:%d with GIAddr %s", request.PeerIP, request.PeerPort, request.Packet.GIAddr)
			response, handlerErr := handlerA(ctx, request)
			t.Logf("responder A reply: nil=%t error=%v", response == nil, handlerErr)
			return response, handlerErr
		},
		OnError: func(err error) { t.Logf("responder A transport error: %v", err) },
	})
	if err != nil {
		t.Fatalf("start DHCP responder A: %v", err)
	}
	defer func() { _ = serverA.Shutdown() }()
	serverB, err := dhcpv4.Start(ctx, primaryB, &dhcpv4.Server{Handler: policyB.OrgDHCPv4PacketHandler(resolverB)})
	if err != nil {
		t.Fatalf("start DHCP responder B: %v", err)
	}
	defer func() { _ = serverB.Shutdown() }()

	relayConn, err := net.ListenPacket("udp4", net.JoinHostPort(interfaceAddress.String(), strconv.Itoa(dhcpv4.DHCPServerPort)))
	if err != nil {
		t.Skipf("bind agent DHCP relay on %s:%d: %v", interfaceAddress, dhcpv4.DHCPServerPort, err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: scopeID, Family: "ipv4", Subnet: prefix.Masked().String(), SiteID: "integration-site", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(ctx, relayConn, nil, primaryA.LocalAddr().(*net.UDPAddr), nil,
		"relay-agent", nil, func(err error) { t.Logf("agent relay error: %v", err) })
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start agent relay listener: %v", err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close agent relay listener: %v", err)
		}
	}()
	applySignedDHCPRelayAssignment(t, listener, assignment)

	client, err := net.ListenUDP("udp4", &net.UDPAddr{Port: dhcpv4.DHCPClientPort})
	if err != nil {
		t.Skipf("bind isolated DHCP client on %s:%d: %v", interfaceAddress, dhcpv4.DHCPClientPort, err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set DHCP relay client deadline: %v", err)
	}
	relayAddress := relayConn.LocalAddr().(*net.UDPAddr)
	clientHardwareAddress := []byte{2, 4, 6, 8, 10, 12}
	discover := dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, XID: 101, Flags: dhcpv4.BroadcastFlag,
		CHAddr:  clientHardwareAddress,
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}
	if err := sendDHCPRelayClientPacket(client, relayAddress, discover); err != nil {
		t.Fatalf("send DHCPDISCOVER through agent: %v", err)
	}
	offer := receiveDHCPRelayClientPacket(t, client)
	if messageType, err := offer.MessageType(); err != nil || messageType != dhcpv4.MessageOffer || !offer.YIAddr.Equal(net.ParseIP(poolStart)) {
		t.Fatalf("relayed DHCP offer from primary A = %#v, error %v", offer, err)
	}
	offered, total, err := store.New(usersDBB).ListOrgDHCPLeases(ctx, 1, scopeID, "offered", 10, 0)
	if err != nil || total != 1 || len(offered) != 1 || offered[0].Address != poolStart {
		t.Fatalf("responder B did not observe the shared offer: leases=%+v total=%d err=%v", offered, total, err)
	}

	if err := listener.SetUpstreams(primaryB.LocalAddr().(*net.UDPAddr), nil); err != nil {
		t.Fatalf("switch agent relay to primary B: %v", err)
	}
	request := dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, XID: 102, Flags: dhcpv4.BroadcastFlag,
		CHAddr: clientHardwareAddress,
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:      {dhcpv4.MessageRequest},
			dhcpv4.OptionRequestedAddress: append([]byte(nil), offer.YIAddr.To4()...),
			dhcpv4.OptionServerIdentifier: serverID.AsSlice(),
		},
	}
	if err := sendDHCPRelayClientPacket(client, relayAddress, request); err != nil {
		t.Fatalf("send DHCPREQUEST through agent to primary B: %v", err)
	}
	ack := receiveDHCPRelayClientPacket(t, client)
	if messageType, err := ack.MessageType(); err != nil || messageType != dhcpv4.MessageAck || !ack.YIAddr.Equal(offer.YIAddr) {
		t.Fatalf("relayed DHCP ACK from primary B = %#v, error %v", ack, err)
	}
	active, total, err := store.New(usersDBB).ListOrgDHCPLeases(ctx, 1, scopeID, "active", 10, 0)
	if err != nil || total != 1 || len(active) != 1 || active[0].Address != poolStart {
		t.Fatalf("responder B did not observe the committed shared lease: leases=%+v total=%d err=%v", active, total, err)
	}
}

func applySignedDHCPRelayAssignment(t *testing.T, listener *agentDHCPRelayListener, assignment DHCPRelayAssignment) {
	t.Helper()
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatalf("generate agent policy signing key: %v", err)
	}
	publicKey, keyID, err := security.AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatalf("derive agent policy signing key: %v", err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	body, err := json.Marshal(agentDHCPRelayPolicy{Assignments: &[]DHCPRelayAssignment{assignment}})
	if err != nil {
		t.Fatalf("encode DHCP relay policy body: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := json.Marshal(agentPolicyPayload{
		AgentID: "relay-agent", Sequence: 1, IssuedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339), Type: "dhcp.relay", Body: body,
	})
	if err != nil {
		t.Fatalf("encode DHCP relay policy payload: %v", err)
	}
	signed, err := security.SignAgentInstruction(privateKey, payload)
	if err != nil {
		t.Fatalf("sign DHCP relay policy: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Redxt-Agent-Signing-Key-ID", keyID)
		w.Header().Set("X-Redxt-Agent-Signing-Public-Key", encodedPublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": []security.SignedAgentInstruction{signed}})
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Identity.AgentID = "relay-agent"
	cfg.Auth.Org = "relay-org"
	cfg.Auth.TrustedSigningKeys = map[string]string{keyID: encodedPublicKey}
	if _, err := pollAgentPolicy(context.Background(), NewHTTPClient(server.URL, "org_agent-token"), cfg,
		filepath.Join(t.TempDir(), "agent.yml"), 0, listener); err != nil {
		t.Fatalf("poll and apply signed relay assignment: %v", err)
	}
	if cfg.LastPolicySequence != 1 || len(listener.assignmentSnapshot()) != 1 {
		t.Fatalf("signed relay policy was not applied: sequence=%d assignments=%+v", cfg.LastPolicySequence, listener.assignmentSnapshot())
	}
}

func openDHCPRelayTestDatabases(t *testing.T, dir string, iface dhcpRelayInterface, interfaceAddress netip.Addr,
	prefix netip.Prefix, poolStart, poolEnd string) (*database.DB, *database.DB, int64) {
	t.Helper()
	ctx := context.Background()
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		_ = serverDB.Close()
		t.Fatalf("ensure server schema: %v", err)
	}
	usersDB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users")
	if err != nil {
		_ = serverDB.Close()
		t.Fatalf("open users database: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		_ = serverDB.Close()
		_ = usersDB.Close()
		t.Fatalf("ensure users schema: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO users (id,username,email,password_hash) VALUES (1,'relay-owner','relay@example.test','hash')`); err != nil {
		t.Fatalf("insert relay owner: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO organizations (id,slug,name,owner_id) VALUES (1,'relay-org','Relay Org',1)`); err != nil {
		t.Fatalf("insert relay organization: %v", err)
	}
	interfaceAddresses, _ := json.Marshal([]string{interfaceAddress.String()})
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`INSERT INTO agents (id,name,scope,owner_id,token_id,status,ip_address,network_addresses,connected_at,last_seen_at)
		 VALUES ('relay-agent','Relay Agent','org','1',9,'online',?,?,?,?)`, interfaceAddress.String(),
		string(interfaceAddresses), database.FormatTime(now.Add(-time.Minute)), database.FormatTime(now)); err != nil {
		t.Fatalf("insert relay agent: %v", err)
	}
	if _, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,scope,agent_id,org_id)
		 VALUES (9,'org',1,'relay-agent','relay-agent-hash','org_','agent','relay-agent',1)`); err != nil {
		t.Fatalf("insert relay agent token: %v", err)
	}
	result, err := database.ExecContext(ctx, usersDB, database.TimeoutWrite,
		`INSERT INTO org_dhcp_scopes (org_id,family,subnet,pool_start,pool_end,relay,enabled)
		 VALUES (1,'ipv4',?,?,?,? ,1)`, prefix.Masked().String(), poolStart, poolEnd,
		`{"assignments":[{"agent_id":"relay-agent","site_id":"integration-site","interface_name":"`+iface.Name+`"}]}`)
	if err != nil {
		t.Fatalf("insert assigned relay scope: %v", err)
	}
	scopeID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read relay scope ID: %v", err)
	}
	return serverDB, usersDB, scopeID
}

func dhcpRelayTestPool(prefix netip.Prefix, interfaceAddress netip.Addr) (string, string, bool) {
	base := binary.BigEndian.Uint32(prefix.Masked().Addr().AsSlice())
	addressCount := uint64(1) << uint(32-prefix.Bits())
	for offset := uint64(1); offset+1 < addressCount-1; offset++ {
		start := netip.AddrFrom4(uint32IPv4(base + uint32(offset)))
		end := netip.AddrFrom4(uint32IPv4(base + uint32(offset+1)))
		if prefix.Contains(start) && prefix.Contains(end) && start != interfaceAddress && end != interfaceAddress {
			return start.String(), end.String(), true
		}
	}
	return "", "", false
}

func uint32IPv4(value uint32) [4]byte {
	var address [4]byte
	binary.BigEndian.PutUint32(address[:], value)
	return address
}

func sendDHCPRelayClientPacket(conn *net.UDPConn, relay *net.UDPAddr, packet dhcpv4.Packet) error {
	wire, err := dhcpv4.MarshalPacket(packet)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(wire, relay)
	return err
}

func receiveDHCPRelayClientPacket(t *testing.T, conn *net.UDPConn) dhcpv4.Packet {
	t.Helper()
	buffer := make([]byte, 1500)
	length, _, err := conn.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCP response through agent relay: %v", err)
	}
	packet, err := dhcpv4.ParsePacket(buffer[:length])
	if err != nil {
		t.Fatalf("parse DHCP response through agent relay: %v", err)
	}
	return packet
}
