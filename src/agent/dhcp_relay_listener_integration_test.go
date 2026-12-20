package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/security"
)

func TestAgentDHCPRelayAppliesSignedPolicyAndForwardsAcrossLivePrimarySwitch(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv4Interface(t)
	primaryA := listenDHCPRelayTestPrimary(t, "127.0.0.1")
	primaryB := listenDHCPRelayTestPrimary(t, "127.0.0.2")
	relayConn, err := net.ListenPacket("udp4", net.JoinHostPort(interfaceAddress.String(), "0"))
	if err != nil {
		t.Fatalf("bind relay listener: %v", err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: 17, Family: "ipv4", Subnet: iface.Subnet, SiteID: "site-a", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), relayConn, nil,
		primaryA.LocalAddr().(*net.UDPAddr), nil, "agent-a", nil, nil)
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start relay listener: %v", err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close relay listener: %v", err)
		}
	}()
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatalf("generate agent instruction signing key: %v", err)
	}
	publicKey, signingKeyID, err := security.AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatalf("derive agent instruction signing key: %v", err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	assignmentBody, err := json.Marshal(agentDHCPRelayPolicy{Assignments: &[]DHCPRelayAssignment{assignment}})
	if err != nil {
		t.Fatalf("encode relay assignment: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := json.Marshal(agentPolicyPayload{
		AgentID: "agent-a", Sequence: 1, IssuedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(2 * time.Minute).Format(time.RFC3339), Type: "dhcp.relay",
		Body: assignmentBody,
	})
	if err != nil {
		t.Fatalf("encode signed relay instruction payload: %v", err)
	}
	signed, err := security.SignAgentInstruction(privateKey, payload)
	if err != nil {
		t.Fatalf("sign relay instruction: %v", err)
	}
	policyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Redxt-Agent-Signing-Key-ID", signingKeyID)
		w.Header().Set("X-Redxt-Agent-Signing-Public-Key", encodedPublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": []security.SignedAgentInstruction{signed}})
	}))
	defer policyServer.Close()
	cfg := DefaultConfig()
	cfg.Identity.AgentID = "agent-a"
	cfg.Auth.TrustedSigningKeys = map[string]string{signingKeyID: encodedPublicKey}
	configPath := filepath.Join(t.TempDir(), "agent.yml")
	if _, err := pollAgentPolicy(context.Background(), NewHTTPClient(policyServer.URL, "adm_agent-token"), cfg, configPath, 0, listener); err != nil {
		t.Fatalf("poll and apply signed DHCP relay policy: %v", err)
	}
	activeAssignments := listener.assignmentSnapshot()
	if cfg.LastPolicySequence != 1 || len(cfg.DHCPRelay) != 1 || len(activeAssignments) != 1 || activeAssignments[0] != assignment {
		t.Fatalf("applied relay policy: sequence=%d assignments=%+v listener=%+v", cfg.LastPolicySequence, cfg.DHCPRelay, activeAssignments)
	}

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: interfaceAddress.AsSlice(), Port: dhcpv4.DHCPClientPort})
	if err != nil {
		t.Skipf("bind DHCPv4 client port %d: %v", dhcpv4.DHCPClientPort, err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCP client deadline: %v", err)
	}
	relayAddress := relayConn.LocalAddr().(*net.UDPAddr)
	for _, target := range []struct {
		xid      uint32
		upstream *net.UDPConn
	}{{xid: 1, upstream: primaryA}, {xid: 2, upstream: primaryB}} {
		xid, upstream := target.xid, target.upstream
		if xid == 2 {
			if err := listener.SetUpstreams(upstream.LocalAddr().(*net.UDPAddr), nil); err != nil {
				t.Fatalf("switch active DHCPv4 primary: %v", err)
			}
		}
		packet := dhcpv4.Packet{
			Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, XID: xid,
			CHAddr:  []byte{2, 4, 6, 8, 10, byte(xid)},
			Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
		}
		wire, err := dhcpv4.MarshalPacket(packet)
		if err != nil {
			t.Fatalf("encode DHCPDISCOVER: %v", err)
		}
		if _, err := client.WriteToUDP(wire, relayAddress); err != nil {
			t.Fatalf("send DHCPDISCOVER to relay: %v", err)
		}
		forwarded := receiveDHCPRelayTestPacket(t, upstream)
		if forwarded.XID != xid || !forwarded.GIAddr.Equal(interfaceAddress.AsSlice()) {
			t.Fatalf("primary %d received XID=%d GIAddr=%s; want XID=%d GIAddr=%s",
				xid, forwarded.XID, forwarded.GIAddr, xid, interfaceAddress)
		}
		identity, err := dhcpv4.ParseRelayAgentInformation(forwarded.Options[dhcpv4.OptionRelayAgentInformation])
		if err != nil || identity.AgentID != "agent-a" || identity.ScopeID != assignment.ScopeID ||
			identity.CircuitID != dhcpv4.RelayCircuitID(assignment.ScopeID, assignment.SiteID, assignment.InterfaceName) {
			t.Fatalf("primary %d received relay identity %#v, error %v", xid, identity, err)
		}
	}
	if err := primaryA.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatalf("set old-primary deadline: %v", err)
	}
	if _, _, err := primaryA.ReadFromUDP(make([]byte, 1500)); err == nil {
		t.Fatal("old primary received a packet after relay failover")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("waiting for old primary: %v", err)
	}
}

func TestAgentDHCPv4RelayListenerReturnsLiveOfferToClient(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv4Interface(t)
	primary := listenDHCPRelayTestPrimary(t, "127.0.0.1")
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: interfaceAddress.AsSlice(), Port: dhcpv4.DHCPClientPort})
	if err != nil {
		t.Skipf("bind DHCPv4 client port %d: %v", dhcpv4.DHCPClientPort, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	relayConn, err := net.ListenPacket("udp4", net.JoinHostPort(interfaceAddress.String(), strconv.Itoa(dhcpv4.DHCPServerPort)))
	if err != nil {
		t.Skipf("bind DHCPv4 relay listener: %v", err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: 28, Family: "ipv4", Subnet: iface.Subnet, SiteID: "v4-return-site", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), relayConn, nil,
		primary.LocalAddr().(*net.UDPAddr), nil, "agent-v4-return", []DHCPRelayAssignment{assignment}, nil)
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start DHCPv4 relay listener: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close DHCPv4 relay listener: %v", err)
		}
	})
	clientHardwareAddress := []byte{2, 4, 6, 8, 10, 12}
	discover := dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: uint8(len(clientHardwareAddress)), XID: 0x102034,
		CHAddr: clientHardwareAddress,
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover},
			dhcpv4.OptionClientID:    {0, 1, 2, 3, 4, 5},
		},
	}
	wire, err := dhcpv4.MarshalPacket(discover)
	if err != nil {
		t.Fatalf("encode DHCPDISCOVER: %v", err)
	}
	if err := client.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv4 client write deadline: %v", err)
	}
	if _, err := client.WriteToUDP(wire, relayConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("send DHCPDISCOVER to relay: %v", err)
	}
	if err := primary.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv4 primary read deadline: %v", err)
	}
	buffer := make([]byte, 1500)
	length, relayPeer, err := primary.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive relayed DHCPDISCOVER: %v", err)
	}
	forwarded, err := dhcpv4.ParsePacket(buffer[:length])
	if err != nil || forwarded.Op != dhcpv4.BOOTPRequest || forwarded.XID != discover.XID ||
		!forwarded.GIAddr.Equal(interfaceAddress.AsSlice()) {
		t.Fatalf("primary received relayed DHCP packet = %#v, error %v", forwarded, err)
	}
	identityData := forwarded.Options[dhcpv4.OptionRelayAgentInformation]
	identity, err := dhcpv4.ParseRelayAgentInformation(identityData)
	if err != nil || identity.AgentID != "agent-v4-return" || identity.ScopeID != assignment.ScopeID ||
		identity.CircuitID != dhcpv4.RelayCircuitID(assignment.ScopeID, assignment.SiteID, assignment.InterfaceName) {
		t.Fatalf("primary received relay identity = %#v, error %v", identity, err)
	}
	if !relayPeer.IP.Equal(interfaceAddress.AsSlice()) || relayPeer.Port != dhcpv4.DHCPServerPort {
		t.Fatalf("relayed DHCPDISCOVER source = %v; want agent %s:%d", relayPeer, interfaceAddress, dhcpv4.DHCPServerPort)
	}
	offer := dhcpv4.Packet{
		Op: dhcpv4.BOOTPReply, HType: forwarded.HType, HLen: forwarded.HLen,
		XID: forwarded.XID, CHAddr: forwarded.CHAddr, YIAddr: net.IP(interfaceAddress.AsSlice()),
		GIAddr: forwarded.GIAddr,
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:           {dhcpv4.MessageOffer},
			dhcpv4.OptionServerIdentifier:      {192, 0, 2, 1},
			dhcpv4.OptionRelayAgentInformation: identityData,
		},
	}
	offerWire, err := dhcpv4.MarshalPacket(offer)
	if err != nil {
		t.Fatalf("encode DHCP Offer: %v", err)
	}
	if _, err := primary.WriteToUDP(offerWire, relayPeer); err != nil {
		t.Fatalf("send DHCP Offer to relay: %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv4 client read deadline: %v", err)
	}
	length, relaySource, err := client.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCP Offer from relay: %v", err)
	}
	if !relaySource.IP.Equal(interfaceAddress.AsSlice()) || relaySource.Port != dhcpv4.DHCPServerPort {
		t.Fatalf("DHCP Offer source = %v; want relay %s:%d", relaySource, interfaceAddress, dhcpv4.DHCPServerPort)
	}
	response, err := dhcpv4.ParsePacket(buffer[:length])
	if err != nil {
		t.Fatalf("parse DHCP Offer received by client: %v", err)
	}
	messageType, err := response.MessageType()
	if err != nil || response.Op != dhcpv4.BOOTPReply || messageType != dhcpv4.MessageOffer ||
		response.XID != discover.XID || !response.YIAddr.Equal(interfaceAddress.AsSlice()) ||
		!response.GIAddr.Equal(net.IPv4zero) {
		t.Fatalf("client DHCP Offer = %#v (type %d), error %v", response, messageType, err)
	}
	if _, ok := response.Options[dhcpv4.OptionRelayAgentInformation]; ok {
		t.Fatal("client DHCP Offer still contains relay-agent information")
	}
	if got := response.Options[dhcpv4.OptionServerIdentifier]; len(got) != 4 || !net.IP(got).Equal(net.IP{192, 0, 2, 1}) {
		t.Fatalf("client DHCP Offer server identifier = %v", got)
	}
}

func TestAgentDHCPv6RelayListenerForwardsLiveSolicitation(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv6Interface(t)
	primary, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: dhcpv6.ServerPort})
	if err != nil {
		t.Skipf("bind isolated DHCPv6 primary on loopback: %v", err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	client, err := net.ListenUDP("udp6", &net.UDPAddr{IP: interfaceAddress.AsSlice(), Port: dhcpv6.ClientPort})
	if err != nil {
		t.Skipf("bind DHCPv6 client port %d: %v", dhcpv6.ClientPort, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	relayConn, err := net.ListenPacket("udp6", net.JoinHostPort(interfaceAddress.String(), strconv.Itoa(dhcpv6.ServerPort)))
	if err != nil {
		t.Skipf("bind DHCPv6 relay listener: %v", err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: 29, Family: "ipv6", Subnet: iface.Subnet, SiteID: "v6-site", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), nil, relayConn, nil,
		primary.LocalAddr().(*net.UDPAddr), "agent-v6", []DHCPRelayAssignment{assignment}, nil)
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start DHCPv6 relay listener: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close DHCPv6 relay listener: %v", err)
		}
	})
	solicit := dhcpv6.Packet{
		MessageType: dhcpv6.MessageSolicit, TransactionID: 0x102030,
		Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: []byte{0, 3, 0, 1, 2, 4, 6, 8}}},
	}
	wire, err := dhcpv6.MarshalPacket(solicit)
	if err != nil {
		t.Fatalf("encode DHCPv6 SOLICIT: %v", err)
	}
	if err := client.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv6 client deadline: %v", err)
	}
	if _, err := client.WriteToUDP(wire, relayConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("send SOLICIT to relay: %v", err)
	}
	if err := primary.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv6 primary deadline: %v", err)
	}
	buffer := make([]byte, dhcpv6.MaxUDPPayload)
	length, _, err := primary.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCPv6 RELAY-FORW: %v", err)
	}
	forward, err := dhcpv6.ParsePacket(buffer[:length])
	if err != nil || forward.MessageType != dhcpv6.MessageRelayForward || forward.LinkAddress != interfaceAddress {
		t.Fatalf("DHCPv6 relay packet = %#v, error %v", forward, err)
	}
	var relayMessage []byte
	var encodedIdentity []byte
	for _, option := range forward.Options {
		switch option.Code {
		case dhcpv6.OptionRelayMsg:
			relayMessage = option.Data
		case dhcpv6.OptionInterfaceID:
			encodedIdentity = option.Data
		}
	}
	identity, err := dhcpv6.ParseRelayInterfaceID(encodedIdentity)
	if err != nil || identity != (dhcpv6.RelayInterfaceID{
		AgentID: "agent-v6", ScopeID: assignment.ScopeID, SiteID: assignment.SiteID, InterfaceName: iface.Name,
	}) {
		t.Fatalf("DHCPv6 Interface-ID = %#v, error %v", identity, err)
	}
	inner, err := dhcpv6.ParsePacket(relayMessage)
	if err != nil || inner.MessageType != dhcpv6.MessageSolicit || inner.TransactionID != solicit.TransactionID {
		t.Fatalf("encapsulated DHCPv6 client packet = %#v, error %v", inner, err)
	}
}

func TestAgentDHCPv6RelayListenerReturnsLiveAdvertiseToClient(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv6Interface(t)
	primary, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: dhcpv6.ServerPort})
	if err != nil {
		t.Skipf("bind isolated DHCPv6 primary on loopback: %v", err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	client, err := net.ListenUDP("udp6", &net.UDPAddr{IP: interfaceAddress.AsSlice(), Port: dhcpv6.ClientPort})
	if err != nil {
		t.Skipf("bind DHCPv6 client port %d: %v", dhcpv6.ClientPort, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	relayConn, err := net.ListenPacket("udp6", net.JoinHostPort(interfaceAddress.String(), strconv.Itoa(dhcpv6.ServerPort)))
	if err != nil {
		t.Skipf("bind DHCPv6 relay listener: %v", err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: 30, Family: "ipv6", Subnet: iface.Subnet, SiteID: "v6-return-site", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), nil, relayConn, nil,
		primary.LocalAddr().(*net.UDPAddr), "agent-v6-return", []DHCPRelayAssignment{assignment}, nil)
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start DHCPv6 relay listener: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close DHCPv6 relay listener: %v", err)
		}
	})
	clientID := []byte{0, 3, 0, 1, 2, 4, 6, 8}
	solicit := dhcpv6.Packet{
		MessageType: dhcpv6.MessageSolicit, TransactionID: 0x102033,
		Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: clientID}},
	}
	wire, err := dhcpv6.MarshalPacket(solicit)
	if err != nil {
		t.Fatalf("encode DHCPv6 SOLICIT: %v", err)
	}
	if err := client.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv6 client write deadline: %v", err)
	}
	if _, err := client.WriteToUDP(wire, relayConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("send SOLICIT to relay: %v", err)
	}
	if err := primary.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv6 primary read deadline: %v", err)
	}
	buffer := make([]byte, dhcpv6.MaxUDPPayload)
	length, relayPeer, err := primary.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCPv6 RELAY-FORW: %v", err)
	}
	forward, err := dhcpv6.ParsePacket(buffer[:length])
	if err != nil || forward.MessageType != dhcpv6.MessageRelayForward || forward.LinkAddress != interfaceAddress {
		t.Fatalf("DHCPv6 relay packet = %#v, error %v", forward, err)
	}
	inner, chain, err := dhcpv6.UnwrapRelayForward(forward)
	if err != nil || inner.MessageType != dhcpv6.MessageSolicit || inner.TransactionID != solicit.TransactionID {
		t.Fatalf("encapsulated DHCPv6 client packet = %#v, error %v", inner, err)
	}
	if got, err := inner.DUID(dhcpv6.OptionClientID); err != nil || string(got) != string(clientID) {
		t.Fatalf("encapsulated client identity = %x, error %v", got, err)
	}
	if len(chain) != 1 || chain[0].PeerAddress != interfaceAddress {
		t.Fatalf("relay path = %#v; want one hop with peer %s", chain, interfaceAddress)
	}
	var encodedIdentity []byte
	for _, option := range forward.Options {
		if option.Code == dhcpv6.OptionInterfaceID {
			encodedIdentity = option.Data
		}
	}
	identity, err := dhcpv6.ParseRelayInterfaceID(encodedIdentity)
	if err != nil || identity != (dhcpv6.RelayInterfaceID{
		AgentID: "agent-v6-return", ScopeID: assignment.ScopeID, SiteID: assignment.SiteID, InterfaceName: iface.Name,
	}) {
		t.Fatalf("DHCPv6 Interface-ID = %#v, error %v", identity, err)
	}
	advertise := dhcpv6.Packet{
		MessageType: dhcpv6.MessageAdvertise, TransactionID: solicit.TransactionID,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientID},
			{Code: dhcpv6.OptionServerID, Data: []byte{0, 1, 0xaa, 0xbb}},
		},
	}
	reply, err := dhcpv6.WrapRelayReply(chain, advertise)
	if err != nil {
		t.Fatalf("wrap DHCPv6 Advertise in RELAY-REPLY: %v", err)
	}
	replyWire, err := dhcpv6.MarshalPacket(reply)
	if err != nil {
		t.Fatalf("encode DHCPv6 RELAY-REPLY: %v", err)
	}
	if _, err := primary.WriteToUDP(replyWire, relayPeer); err != nil {
		t.Fatalf("send DHCPv6 RELAY-REPLY to relay: %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv6 client read deadline: %v", err)
	}
	length, relaySource, err := client.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCPv6 Advertise from relay: %v", err)
	}
	if relaySource.Port != dhcpv6.ServerPort || !relaySource.IP.Equal(interfaceAddress.AsSlice()) {
		t.Fatalf("DHCPv6 Advertise source = %v; want relay %s:%d", relaySource, interfaceAddress, dhcpv6.ServerPort)
	}
	response, err := dhcpv6.ParsePacket(buffer[:length])
	if err != nil || response.MessageType != dhcpv6.MessageAdvertise || response.TransactionID != solicit.TransactionID {
		t.Fatalf("client DHCPv6 response = %#v, error %v", response, err)
	}
	if _, err := response.DUID(dhcpv6.OptionClientID); err != nil {
		t.Fatalf("client response lost the client identifier: %v", err)
	}
	if _, err := response.DUID(dhcpv6.OptionServerID); err != nil {
		t.Fatalf("client response lost the server identifier: %v", err)
	}
}

func TestAgentDHCPv6RelayListenerForwardsAcrossLivePrimarySwitch(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv6Interface(t)
	primaryA := listenDHCPRelayTestPrimary6(t, "::1")
	primaryB := listenDHCPRelayTestPrimary6(t, interfaceAddress.String())
	client, err := net.ListenUDP("udp6", &net.UDPAddr{IP: interfaceAddress.AsSlice(), Port: dhcpv6.ClientPort})
	if err != nil {
		t.Skipf("bind DHCPv6 client port %d: %v", dhcpv6.ClientPort, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	relayConn, err := net.ListenPacket("udp6", net.JoinHostPort(interfaceAddress.String(), "0"))
	if err != nil {
		t.Skipf("bind DHCPv6 relay listener: %v", err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: 31, Family: "ipv6", Subnet: iface.Subnet, SiteID: "v6-failover-site", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), nil, relayConn, nil,
		primaryA.LocalAddr().(*net.UDPAddr), "agent-v6-failover", []DHCPRelayAssignment{assignment}, nil)
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start DHCPv6 relay listener: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close DHCPv6 relay listener: %v", err)
		}
	})
	for _, target := range []struct {
		transactionID uint32
		primary       *net.UDPConn
	}{{transactionID: 0x102031, primary: primaryA}, {transactionID: 0x102032, primary: primaryB}} {
		if target.primary == primaryB {
			if err := listener.SetUpstreams(nil, primaryB.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatalf("switch active DHCPv6 primary: %v", err)
			}
		}
		solicit := dhcpv6.Packet{
			MessageType: dhcpv6.MessageSolicit, TransactionID: target.transactionID,
			Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: []byte{0, 3, 0, 1, 2, 4, 6, 8}}},
		}
		wire, err := dhcpv6.MarshalPacket(solicit)
		if err != nil {
			t.Fatalf("encode DHCPv6 SOLICIT: %v", err)
		}
		if err := client.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatalf("set DHCPv6 client deadline: %v", err)
		}
		if _, err := client.WriteToUDP(wire, relayConn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("send DHCPv6 SOLICIT to relay: %v", err)
		}
		forward := receiveDHCPRelayTestPacket6(t, target.primary)
		if forward.MessageType != dhcpv6.MessageRelayForward || forward.LinkAddress != interfaceAddress {
			t.Fatalf("primary %s received relay packet %#v; want RELAY-FORW with link address %s",
				target.primary.LocalAddr(), forward, interfaceAddress)
		}
		var encodedIdentity []byte
		for _, option := range forward.Options {
			if option.Code == dhcpv6.OptionInterfaceID {
				encodedIdentity = option.Data
			}
		}
		identity, err := dhcpv6.ParseRelayInterfaceID(encodedIdentity)
		if err != nil || identity != (dhcpv6.RelayInterfaceID{
			AgentID: "agent-v6-failover", ScopeID: assignment.ScopeID,
			SiteID: assignment.SiteID, InterfaceName: iface.Name,
		}) {
			t.Fatalf("primary %s received Interface-ID %#v, error %v", target.primary.LocalAddr(), identity, err)
		}
		var relayMessage []byte
		for _, option := range forward.Options {
			if option.Code == dhcpv6.OptionRelayMsg {
				relayMessage = option.Data
			}
		}
		inner, err := dhcpv6.ParsePacket(relayMessage)
		if err != nil || inner.MessageType != dhcpv6.MessageSolicit || inner.TransactionID != target.transactionID {
			t.Fatalf("primary %s received encapsulated client packet %#v, error %v", target.primary.LocalAddr(), inner, err)
		}
	}
	if err := primaryA.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatalf("set old-primary deadline: %v", err)
	}
	if _, _, err := primaryA.ReadFromUDP(make([]byte, dhcpv6.MaxUDPPayload)); err == nil {
		t.Fatal("old DHCPv6 primary received a packet after relay failover")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("waiting for old DHCPv6 primary: %v", err)
	}
}

type dhcpRelayInterface struct {
	Name   string
	Subnet string
}

func liveDHCPRelayIPv4Interface(t *testing.T) (dhcpRelayInterface, netip.Addr) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("enumerate interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Is4() && !prefix.Addr().IsLoopback() && !prefix.Addr().IsLinkLocalUnicast() {
				return dhcpRelayInterface{Name: iface.Name, Subnet: prefix.Masked().String()}, prefix.Addr()
			}
		}
	}
	t.Skip("no active non-loopback IPv4 interface is available")
	return dhcpRelayInterface{}, netip.Addr{}
}

func liveDHCPRelayIPv6Interface(t *testing.T) (dhcpRelayInterface, netip.Addr) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("enumerate interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Is6() && !prefix.Addr().IsLoopback() && !prefix.Addr().IsLinkLocalUnicast() {
				return dhcpRelayInterface{Name: iface.Name, Subnet: prefix.Masked().String()}, prefix.Addr()
			}
		}
	}
	t.Skip("no active non-loopback IPv6 interface is available")
	return dhcpRelayInterface{}, netip.Addr{}
}

func listenDHCPRelayTestPrimary(t *testing.T, address string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(address), Port: dhcpv4.DHCPServerPort})
	if err != nil {
		t.Skipf("bind isolated DHCPv4 primary on %s:%s: %v", address, strconv.Itoa(dhcpv4.DHCPServerPort), err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func listenDHCPRelayTestPrimary6(t *testing.T, address string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(address), Port: dhcpv6.ServerPort})
	if err != nil {
		t.Skipf("bind isolated DHCPv6 primary on [%s]:%s: %v", address, strconv.Itoa(dhcpv6.ServerPort), err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func receiveDHCPRelayTestPacket6(t *testing.T, conn *net.UDPConn) dhcpv6.Packet {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCPv6 primary deadline: %v", err)
	}
	buffer := make([]byte, dhcpv6.MaxUDPPayload)
	length, _, err := conn.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCPv6 relay packet: %v", err)
	}
	packet, err := dhcpv6.ParsePacket(buffer[:length])
	if err != nil {
		t.Fatalf("parse DHCPv6 relay packet: %v", err)
	}
	return packet
}

func receiveDHCPRelayTestPacket(t *testing.T, conn *net.UDPConn) dhcpv4.Packet {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set DHCP primary deadline: %v", err)
	}
	buffer := make([]byte, 1500)
	length, _, err := conn.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive DHCP relay packet: %v", err)
	}
	packet, err := dhcpv4.ParsePacket(buffer[:length])
	if err != nil {
		t.Fatalf("parse DHCP relay packet: %v", err)
	}
	return packet
}
