package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type agentDHCPRelayListener struct {
	agentID     string
	upstreamV4  *net.UDPAddr
	upstreamV6  *net.UDPAddr
	v4          *ipv4.PacketConn
	v6          *ipv6.PacketConn
	v4Conn      net.PacketConn
	v6Conn      net.PacketConn
	cancel      context.CancelFunc
	onError     func(error)
	assignments []DHCPRelayAssignment
	mu          sync.RWMutex
	once        sync.Once
	wg          sync.WaitGroup
}

type agentDHCPRelaySockets struct {
	v4     net.PacketConn
	v6     net.PacketConn
	dnsUDP net.PacketConn
	dnsTCP net.Listener
	dot    net.Listener
	doq    net.PacketConn
	http   net.Listener
}

func bindAgentDHCPRelaySockets(dnsConfig DNSListenerConfig, httpConfig HTTPListenerConfig) (agentDHCPRelaySockets, []error) {
	var sockets agentDHCPRelaySockets
	var bindErrors []error
	var err error
	sockets.v4, err = net.ListenPacket("udp4", net.JoinHostPort("0.0.0.0", fmt.Sprint(dhcpv4.DHCPServerPort)))
	if err != nil {
		bindErrors = append(bindErrors, fmt.Errorf("bind DHCPv4 relay socket: %w", err))
	}
	sockets.v6, err = net.ListenPacket("udp6", net.JoinHostPort("::", fmt.Sprint(dhcpv6.ServerPort)))
	if err != nil {
		bindErrors = append(bindErrors, fmt.Errorf("bind DHCPv6 relay socket: %w", err))
	}
	if dnsConfig.Enabled {
		address := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(dnsConfig.Address), "["), "]")
		dnsAddress := net.JoinHostPort(address, strconv.Itoa(dnsConfig.Port))
		sockets.dnsUDP, err = net.ListenPacket("udp", dnsAddress)
		if err != nil {
			bindErrors = append(bindErrors, fmt.Errorf("bind agent DNS UDP listener: %w", err))
		} else {
			sockets.dnsTCP, err = net.Listen("tcp", dnsAddress)
			if err != nil {
				_ = sockets.dnsUDP.Close()
				sockets.dnsUDP = nil
				bindErrors = append(bindErrors, fmt.Errorf("bind agent DNS TCP listener: %w", err))
			}
		}
		if dnsConfig.DoT.Enabled {
			address := agentDNSListenerAddress(dnsConfig.DoT)
			sockets.dot, err = net.Listen("tcp", address)
			if err != nil {
				bindErrors = append(bindErrors, fmt.Errorf("bind agent DoT listener: %w", err))
			}
		}
		if dnsConfig.DoQ.Enabled {
			address := agentDNSListenerAddress(dnsConfig.DoQ)
			sockets.doq, err = net.ListenPacket("udp", address)
			if err != nil {
				bindErrors = append(bindErrors, fmt.Errorf("bind agent DoQ listener: %w", err))
			}
		}
	}
	sockets.http, err = bindAgentHealthHTTPListener(httpConfig)
	if err != nil {
		bindErrors = append(bindErrors, fmt.Errorf("bind agent health HTTP listener: %w", err))
	}
	return sockets, bindErrors
}

func bindAgentHealthHTTPListener(config HTTPListenerConfig) (net.Listener, error) {
	address := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(config.Address), "["), "]")
	if net.ParseIP(address) == nil || config.Port < 1 || config.Port > 65535 {
		return nil, errors.New("invalid agent health HTTP listener address or port")
	}
	return net.Listen("tcp", net.JoinHostPort(address, strconv.Itoa(config.Port)))
}

func (s agentDHCPRelaySockets) Close() error {
	var errs []error
	closePacket := func(conn net.PacketConn) {
		if conn != nil {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
	}
	closeListener := func(conn net.Listener) {
		if conn != nil {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
	}
	closePacket(s.v4)
	closePacket(s.v6)
	closePacket(s.dnsUDP)
	closePacket(s.doq)
	closeListener(s.dnsTCP)
	closeListener(s.dot)
	closeListener(s.http)
	return errors.Join(errs...)
}

func agentDNSListenerAddress(config DNSProtocolListenerConfig) string {
	address := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(config.Address), "["), "]")
	return net.JoinHostPort(address, strconv.Itoa(config.Port))
}

func startAgentDHCPRelayListener(ctx context.Context, v4Conn, v6Conn net.PacketConn,
	upstreamV4, upstreamV6 *net.UDPAddr, agentID string, assignments []DHCPRelayAssignment,
	onError func(error)) (*agentDHCPRelayListener, error) {
	if ctx == nil || agentID == "" || v4Conn == nil && v6Conn == nil {
		return nil, fmt.Errorf("DHCP relay listener requires context, agent identity, and a bound socket")
	}
	if len(assignments) > 0 {
		if err := validateAgentDHCPRelayInterfaces(assignments); err != nil {
			return nil, err
		}
	}
	listener := &agentDHCPRelayListener{
		agentID: agentID, upstreamV4: cloneAgentUDPAddr(upstreamV4), upstreamV6: cloneAgentUDPAddr(upstreamV6),
		v4Conn: v4Conn, v6Conn: v6Conn, onError: onError, assignments: append([]DHCPRelayAssignment(nil), assignments...),
	}
	if v4Conn != nil {
		if upstreamV4 != nil && !validAgentDHCPRelayUpstream(upstreamV4, true) {
			return nil, fmt.Errorf("DHCPv4 relay listener requires an IPv4 primary on port %d", dhcpv4.DHCPServerPort)
		}
		listener.v4 = ipv4.NewPacketConn(v4Conn)
		if err := listener.v4.SetControlMessage(ipv4.FlagInterface, true); err != nil {
			return nil, fmt.Errorf("enable DHCPv4 interface packet information: %w", err)
		}
		if err := enableAgentDHCPv4Broadcast(v4Conn); err != nil {
			return nil, fmt.Errorf("enable DHCPv4 broadcast replies: %w", err)
		}
	}
	if v6Conn != nil {
		if upstreamV6 != nil && !validAgentDHCPRelayUpstream(upstreamV6, false) {
			return nil, fmt.Errorf("DHCPv6 relay listener requires an IPv6 primary on port %d", dhcpv6.ServerPort)
		}
		listener.v6 = ipv6.NewPacketConn(v6Conn)
		if err := listener.v6.SetControlMessage(ipv6.FlagInterface, true); err != nil {
			return nil, fmt.Errorf("enable DHCPv6 interface packet information: %w", err)
		}
	}
	listenerCtx, cancel := context.WithCancel(ctx)
	listener.cancel = cancel
	if listener.v4 != nil {
		listener.wg.Add(1)
		go listener.serveV4(listenerCtx)
	}
	if listener.v6 != nil {
		listener.wg.Add(1)
		go listener.serveV6(listenerCtx)
	}
	return listener, nil
}

func validAgentDHCPRelayUpstream(address *net.UDPAddr, ipv4Family bool) bool {
	if address == nil || address.Port < 1 || address.IP == nil {
		return false
	}
	if ipv4Family {
		return address.Port == dhcpv4.DHCPServerPort && address.IP.To4() != nil
	}
	return address.Port == dhcpv6.ServerPort && address.IP.To4() == nil && address.IP.To16() != nil
}

func (s *agentDHCPRelayListener) SetAssignments(assignments []DHCPRelayAssignment) error {
	if s == nil {
		return fmt.Errorf("DHCP relay listener is unavailable")
	}
	if err := validateAgentDHCPRelayInterfaces(assignments); err != nil {
		return err
	}
	if s.v4 == nil {
		for _, assignment := range assignments {
			if assignment.Family == "ipv4" {
				return fmt.Errorf("DHCPv4 relay listener was not bound before privilege drop")
			}
		}
	} else {
		s.mu.RLock()
		upstreamAvailable := s.upstreamV4 != nil
		s.mu.RUnlock()
		for _, assignment := range assignments {
			if assignment.Family == "ipv4" && !upstreamAvailable {
				return fmt.Errorf("DHCPv4 primary address is unavailable")
			}
		}
	}
	if s.v6 == nil {
		for _, assignment := range assignments {
			if assignment.Family == "ipv6" {
				return fmt.Errorf("DHCPv6 relay listener was not bound before privilege drop")
			}
		}
	} else {
		s.mu.RLock()
		upstreamAvailable := s.upstreamV6 != nil
		s.mu.RUnlock()
		for _, assignment := range assignments {
			if assignment.Family == "ipv6" && !upstreamAvailable {
				return fmt.Errorf("DHCPv6 primary address is unavailable")
			}
		}
	}
	s.mu.Lock()
	s.assignments = append([]DHCPRelayAssignment(nil), assignments...)
	s.mu.Unlock()
	return nil
}

func (s *agentDHCPRelayListener) assignmentSnapshot() []DHCPRelayAssignment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]DHCPRelayAssignment(nil), s.assignments...)
}

func (s *agentDHCPRelayListener) SetUpstreams(upstreamV4, upstreamV6 *net.UDPAddr) error {
	if s == nil {
		return fmt.Errorf("DHCP relay listener is unavailable")
	}
	if upstreamV4 != nil && (s.v4 == nil || !validAgentDHCPRelayUpstream(upstreamV4, true)) {
		return fmt.Errorf("invalid DHCPv4 primary address")
	}
	if upstreamV6 != nil && (s.v6 == nil || !validAgentDHCPRelayUpstream(upstreamV6, false)) {
		return fmt.Errorf("invalid DHCPv6 primary address")
	}
	s.mu.Lock()
	s.upstreamV4 = cloneAgentUDPAddr(upstreamV4)
	s.upstreamV6 = cloneAgentUDPAddr(upstreamV6)
	s.mu.Unlock()
	return nil
}

func (s *agentDHCPRelayListener) upstreamSnapshot() (*net.UDPAddr, *net.UDPAddr) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneAgentUDPAddr(s.upstreamV4), cloneAgentUDPAddr(s.upstreamV6)
}

func (s *agentDHCPRelayListener) serveV4(ctx context.Context) {
	defer s.wg.Done()
	stopClose := context.AfterFunc(ctx, func() { _ = s.v4Conn.Close() })
	defer stopClose()
	buffer := make([]byte, 65535)
	for {
		length, control, peer, err := s.v4.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() == nil {
				s.report(fmt.Errorf("receive DHCPv4 relay packet: %w", err))
			}
			return
		}
		if control == nil || control.IfIndex < 1 {
			s.report(fmt.Errorf("drop DHCPv4 packet without receiving-interface metadata"))
			continue
		}
		iface, err := net.InterfaceByIndex(control.IfIndex)
		if err != nil {
			s.report(fmt.Errorf("resolve DHCPv4 receiving interface: %w", err))
			continue
		}
		addresses, err := agentInterfaceAddressStrings(iface)
		if err != nil {
			s.report(err)
			continue
		}
		peerUDP, ok := peer.(*net.UDPAddr)
		if !ok {
			s.report(fmt.Errorf("drop DHCPv4 packet from a non-UDP peer"))
			continue
		}
		upstreamV4, _ := s.upstreamSnapshot()
		outgoing, err := processAgentDHCPv4Datagram(buffer[:length], peerUDP, upstreamV4,
			s.agentID, iface.Name, s.assignmentSnapshot(), addresses)
		if err != nil {
			s.report(err)
			continue
		}
		for _, datagram := range outgoing {
			var controlMessage *ipv4.ControlMessage
			if datagram.Target.Port == dhcpv4.DHCPClientPort {
				controlMessage = &ipv4.ControlMessage{IfIndex: iface.Index, TTL: 1}
			}
			if _, err := s.v4.WriteTo(datagram.Payload, controlMessage, datagram.Target); err != nil {
				s.report(fmt.Errorf("send DHCPv4 relay packet: %w", err))
			}
		}
	}
}

func (s *agentDHCPRelayListener) serveV6(ctx context.Context) {
	defer s.wg.Done()
	stopClose := context.AfterFunc(ctx, func() { _ = s.v6Conn.Close() })
	defer stopClose()
	buffer := make([]byte, dhcpv6.MaxUDPPayload)
	for {
		length, control, peer, err := s.v6.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() == nil {
				s.report(fmt.Errorf("receive DHCPv6 relay packet: %w", err))
			}
			return
		}
		if control == nil || control.IfIndex < 1 {
			s.report(fmt.Errorf("drop DHCPv6 packet without receiving-interface metadata"))
			continue
		}
		iface, err := net.InterfaceByIndex(control.IfIndex)
		if err != nil {
			s.report(fmt.Errorf("resolve DHCPv6 receiving interface: %w", err))
			continue
		}
		addresses, err := agentInterfaceAddressStrings(iface)
		if err != nil {
			s.report(err)
			continue
		}
		peerUDP, ok := peer.(*net.UDPAddr)
		if !ok {
			s.report(fmt.Errorf("drop DHCPv6 packet from a non-UDP peer"))
			continue
		}
		_, upstreamV6 := s.upstreamSnapshot()
		outgoing, err := processAgentDHCPv6Datagram(buffer[:length], peerUDP, upstreamV6,
			s.agentID, iface.Name, s.assignmentSnapshot(), addresses)
		if err != nil {
			s.report(err)
			continue
		}
		for _, datagram := range outgoing {
			var controlMessage *ipv6.ControlMessage
			if datagram.Target.Port == dhcpv6.ClientPort {
				controlMessage = &ipv6.ControlMessage{IfIndex: iface.Index, HopLimit: 1}
			}
			if _, err := s.v6.WriteTo(datagram.Payload, controlMessage, datagram.Target); err != nil {
				s.report(fmt.Errorf("send DHCPv6 relay packet: %w", err))
			}
		}
	}
}

func agentInterfaceAddressStrings(iface *net.Interface) ([]string, error) {
	if iface == nil {
		return nil, fmt.Errorf("DHCP relay interface is unavailable")
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read DHCP relay interface %q addresses: %w", iface.Name, err)
	}
	values := make([]string, 0, len(addresses))
	for _, address := range addresses {
		values = append(values, address.String())
	}
	return values, nil
}

func (s *agentDHCPRelayListener) report(err error) {
	if s != nil && s.onError != nil && err != nil {
		s.onError(err)
	}
}

func (s *agentDHCPRelayListener) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.once.Do(func() {
		s.cancel()
		closeErr = errors.Join(closePacketConn(s.v4Conn), closePacketConn(s.v6Conn))
		s.wg.Wait()
	})
	return closeErr
}

func closePacketConn(conn net.PacketConn) error {
	if conn == nil {
		return nil
	}
	err := conn.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
