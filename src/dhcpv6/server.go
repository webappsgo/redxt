package dhcpv6

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/ipv6"
)

const (
	ServerPort = 547
	ClientPort = 546
)

// Request combines a valid DHCPv6 message with its observed peer and socket metadata.
type Request struct {
	Packet         Packet
	RelayChain     []Packet
	PeerIP         netip.Addr
	PeerPort       int
	LocalIP        netip.Addr
	DestinationIP  netip.Addr
	InterfaceIndex int
}

// PacketHandler applies server policy to one parsed request. Returning nil
// silently drops the message.
type PacketHandler func(context.Context, Request) (*Packet, error)

// Server serves DHCPv6 datagrams on an operator-bound UDP socket.
type Server struct {
	Handler       PacketHandler
	OnError       func(error)
	MaxConcurrent int
	QueueSize     int
	errorMu       sync.Mutex
}

// Serve handles DHCPv6 packets until the context is cancelled or the socket
// fails. The socket is closed when Serve returns.
func (s *Server) Serve(ctx context.Context, conn net.PacketConn) error {
	return s.serve(ctx, conn, nil)
}

func (s *Server) serve(ctx context.Context, conn net.PacketConn, ready chan<- error) error {
	signalReady := func(err error) {
		if ready == nil {
			return
		}
		ready <- err
		ready = nil
	}
	if s == nil || s.Handler == nil || ctx == nil || conn == nil {
		err := errors.New("dhcpv6: context, packet connection, and handler are required")
		signalReady(err)
		return err
	}
	serveCtx, cancel := context.WithCancel(ctx)
	stopClose := context.AfterFunc(serveCtx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		_ = conn.Close()
	}()
	var packetInfo *ipv6.PacketConn
	if _, ok := conn.(*net.UDPConn); ok {
		packetInfo = ipv6.NewPacketConn(conn)
		if err := packetInfo.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err != nil {
			cancel()
			serveErr := fmt.Errorf("dhcpv6: enable destination and interface metadata: %w", err)
			signalReady(serveErr)
			return serveErr
		}
		if err := joinServerMulticastGroups(packetInfo, conn.LocalAddr()); err != nil {
			cancel()
			signalReady(err)
			return err
		}
	}
	signalReady(nil)
	workerCount := s.MaxConcurrent
	if workerCount < 1 {
		workerCount = 32
	} else if workerCount > 256 {
		workerCount = 256
	}
	queueSize := s.QueueSize
	if queueSize < 1 {
		queueSize = workerCount * 2
	} else if queueSize > 1024 {
		queueSize = 1024
	}
	type datagram struct {
		packet         []byte
		peer           net.Addr
		destinationIP  netip.Addr
		interfaceIndex int
	}
	queue := make(chan datagram, queueSize)
	var workers sync.WaitGroup
	for range workerCount {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-serveCtx.Done():
					return
				case item, ok := <-queue:
					if !ok || serveCtx.Err() != nil {
						return
					}
					s.handleDatagram(serveCtx, conn, item.peer, item.packet, item.destinationIP, item.interfaceIndex)
				}
			}
		}()
	}
	defer func() {
		cancel()
		close(queue)
		workers.Wait()
	}()
	buffer := make([]byte, MaxUDPPayload)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			if serveCtx.Err() != nil {
				return nil
			}
			return fmt.Errorf("dhcpv6: set read deadline: %w", err)
		}
		var length int
		var peer net.Addr
		var destinationIP netip.Addr
		interfaceIndex := 0
		var err error
		if packetInfo != nil {
			var control *ipv6.ControlMessage
			length, control, peer, err = packetInfo.ReadFrom(buffer)
			destinationIP, interfaceIndex = packetDestinationMetadata(control)
		} else {
			length, peer, err = conn.ReadFrom(buffer)
		}
		if err != nil {
			if serveCtx.Err() != nil {
				return nil
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			return fmt.Errorf("dhcpv6: receive packet: %w", err)
		}
		item := datagram{packet: append([]byte(nil), buffer[:length]...), peer: clonePeer(peer), destinationIP: destinationIP, interfaceIndex: interfaceIndex}
		select {
		case queue <- item:
		default:
			s.reportError(errors.New("dhcpv6: request queue is full"))
		}
	}
}

func joinServerMulticastGroups(packetInfo *ipv6.PacketConn, local net.Addr) error {
	listener, ok := local.(*net.UDPAddr)
	if !ok {
		return errors.New("dhcpv6: listener address is not UDP")
	}
	var boundAddress netip.Addr
	if listener.IP != nil && !listener.IP.IsUnspecified() {
		parsed, valid := netip.AddrFromSlice(listener.IP)
		if !valid || !parsed.Is6() || parsed.Is4In6() {
			return errors.New("dhcpv6: listener address is not IPv6")
		}
		boundAddress = parsed.WithZone(listener.Zone)
		if boundAddress.IsLoopback() {
			return nil
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("dhcpv6: enumerate interfaces for multicast membership: %w", err)
	}
	group := &net.UDPAddr{IP: net.ParseIP("ff02::1:2")}
	joined := 0
	var joinErrors []error
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		addresses, addressErr := iface.Addrs()
		if addressErr != nil || !interfaceHasIPv6Address(addresses) {
			continue
		}
		if boundAddress.IsValid() && !dhcpv6InterfaceHasAddress(addresses, boundAddress) {
			continue
		}
		if err := packetInfo.JoinGroup(&iface, group); err != nil {
			joinErrors = append(joinErrors, fmt.Errorf("interface %s: %w", iface.Name, err))
			continue
		}
		joined++
	}
	if joined == 0 {
		if len(joinErrors) == 0 {
			return errors.New("dhcpv6: no active IPv6 multicast interface is available for ff02::1:2")
		}
		return fmt.Errorf("dhcpv6: join ff02::1:2: %w", errors.Join(joinErrors...))
	}
	return nil
}

func interfaceHasIPv6Address(addresses []net.Addr) bool {
	for _, address := range addresses {
		parsed, err := netip.ParseAddr(address.String())
		if err != nil {
			prefix, prefixErr := netip.ParsePrefix(address.String())
			if prefixErr != nil {
				continue
			}
			parsed = prefix.Addr()
		}
		if parsed.Is6() && !parsed.Is4In6() && !parsed.IsUnspecified() && !parsed.IsMulticast() {
			return true
		}
	}
	return false
}

func dhcpv6InterfaceHasAddress(addresses []net.Addr, expected netip.Addr) bool {
	for _, address := range addresses {
		parsed, err := netip.ParseAddr(address.String())
		if err != nil {
			prefix, prefixErr := netip.ParsePrefix(address.String())
			if prefixErr != nil {
				continue
			}
			parsed = prefix.Addr()
		}
		if parsed.Unmap() == expected.WithZone("").Unmap() {
			return true
		}
	}
	return false
}

func packetDestinationMetadata(control *ipv6.ControlMessage) (netip.Addr, int) {
	if control == nil {
		return netip.Addr{}, 0
	}
	address, ok := netip.AddrFromSlice(control.Dst)
	if !ok || !address.Is6() || address.Is4In6() {
		return netip.Addr{}, control.IfIndex
	}
	return address, control.IfIndex
}

func (s *Server) handleDatagram(ctx context.Context, conn net.PacketConn, peer net.Addr, wire []byte, destinationIP netip.Addr, interfaceIndex int) {
	request, err := ParsePacket(wire)
	if err != nil {
		s.reportError(errors.New("dhcpv6: malformed request"))
		return
	}
	if err := s.processWithMetadata(ctx, conn, peer, request, destinationIP, interfaceIndex); err != nil {
		s.reportError(err)
	}
}

func (s *Server) reportError(err error) {
	if s.OnError != nil {
		s.errorMu.Lock()
		s.OnError(err)
		s.errorMu.Unlock()
	}
}

func (s *Server) process(ctx context.Context, conn net.PacketConn, peer net.Addr, request Packet) error {
	return s.processWithMetadata(ctx, conn, peer, request, netip.Addr{}, 0)
}

func (s *Server) processWithMetadata(ctx context.Context, conn net.PacketConn, peer net.Addr, request Packet,
	destinationIP netip.Addr, interfaceIndex int) error {
	if !isServerRequest(request.MessageType) {
		return nil
	}
	peerIP, peerPort := peerAddress(peer)
	if !peerIP.IsValid() || !peerIP.Is6() || peerIP.Is4In6() || peerIP.IsUnspecified() || peerIP.IsMulticast() {
		return nil
	}
	if request.MessageType == MessageRelayForward {
		if peerPort != ServerPort {
			return nil
		}
	} else if peerPort != ClientPort {
		return nil
	}
	response, err := s.Handler(ctx, Request{
		Packet: clonePacket(request), PeerIP: peerIP, PeerPort: peerPort,
		LocalIP: listenerAddress(conn.LocalAddr()), DestinationIP: destinationIP, InterfaceIndex: interfaceIndex,
	})
	if err != nil || response == nil {
		return err
	}
	if request.MessageType == MessageRelayForward {
		if response.MessageType != MessageRelayReply {
			return errors.New("dhcpv6: relay request handler must return a relay-reply")
		}
		response.HopCount = request.HopCount
		response.LinkAddress = request.LinkAddress
		response.PeerAddress = request.PeerAddress
		response.Options = echoRelayInterfaceID(request.Options, response.Options)
	} else {
		if response.MessageType != MessageAdvertise && response.MessageType != MessageReply {
			return errors.New("dhcpv6: client request handler returned an invalid response message type")
		}
		response.TransactionID = request.TransactionID
	}
	wire, err := MarshalPacket(*response)
	if err != nil {
		return fmt.Errorf("dhcpv6: encode response: %w", err)
	}
	if _, err := conn.WriteTo(wire, responseTarget(request, peerIP)); err != nil {
		return fmt.Errorf("dhcpv6: send response: %w", err)
	}
	return nil
}

func isServerRequest(messageType byte) bool {
	return messageType == MessageRelayForward ||
		messageType >= MessageSolicit && messageType <= MessageDecline ||
		messageType == MessageInformation
}

func echoRelayInterfaceID(requestOptions, responseOptions []Option) []Option {
	var interfaceID []byte
	for _, option := range requestOptions {
		if option.Code == OptionInterfaceID {
			interfaceID = append([]byte(nil), option.Data...)
			break
		}
	}
	options := make([]Option, 0, len(responseOptions)+1)
	for _, option := range responseOptions {
		if option.Code != OptionInterfaceID {
			options = append(options, option)
		}
	}
	for index, option := range options {
		options[index].Data = append([]byte(nil), option.Data...)
	}
	for _, option := range requestOptions {
		if option.Code == OptionInterfaceID {
			options = append(options, Option{Code: OptionInterfaceID, Data: interfaceID})
			break
		}
	}
	return options
}

func responseTarget(request Packet, peer netip.Addr) net.Addr {
	port := ClientPort
	if request.MessageType == MessageRelayForward {
		port = ServerPort
	}
	return &net.UDPAddr{IP: net.IP(peer.AsSlice()), Port: port, Zone: peer.Zone()}
}

func listenerAddress(address net.Addr) netip.Addr {
	local, ok := address.(*net.UDPAddr)
	if !ok || local.IP == nil || local.IP.IsUnspecified() {
		return netip.Addr{}
	}
	parsed, ok := netip.AddrFromSlice(local.IP)
	if !ok || !parsed.Is6() || parsed.Is4In6() || parsed.IsUnspecified() {
		return netip.Addr{}
	}
	parsed = parsed.WithZone(local.Zone)
	return parsed
}

func peerAddress(peer net.Addr) (netip.Addr, int) {
	address, ok := peer.(*net.UDPAddr)
	if !ok || address.IP == nil {
		return netip.Addr{}, 0
	}
	parsed, ok := netip.AddrFromSlice(address.IP)
	if !ok {
		return netip.Addr{}, 0
	}
	parsed = parsed.WithZone(address.Zone)
	return parsed, address.Port
}

func clonePeer(peer net.Addr) net.Addr {
	address, ok := peer.(*net.UDPAddr)
	if !ok {
		return peer
	}
	copy := *address
	copy.IP = append(net.IP(nil), address.IP...)
	return &copy
}

func clonePacket(packet Packet) Packet {
	options := make([]Option, len(packet.Options))
	for index, option := range packet.Options {
		options[index] = Option{Code: option.Code, Data: append([]byte(nil), option.Data...)}
	}
	return Packet{
		MessageType: packet.MessageType, TransactionID: packet.TransactionID,
		HopCount: packet.HopCount, LinkAddress: packet.LinkAddress,
		PeerAddress: packet.PeerAddress, Options: options,
	}
}
