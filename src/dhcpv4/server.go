package dhcpv4

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

const (
	BOOTPRequest   byte = 1
	BOOTPReply     byte = 2
	BroadcastFlag       = 0x8000
	DHCPServerPort      = 67
	DHCPClientPort      = 68
)

// Request combines a valid DHCPv4 packet with its observed peer and socket metadata.
type Request struct {
	Packet         Packet
	PeerIP         net.IP
	PeerPort       int
	LocalIP        net.IP
	DestinationIP  net.IP
	InterfaceIndex int
}

// PacketHandler applies DHCP lease and policy decisions to one valid client
// request. It may return nil to silently drop a request.
type PacketHandler func(context.Context, Request) (*Packet, error)

// Server serves DHCPv4 datagrams on an operator-bound UDP socket.
type Server struct {
	Handler       PacketHandler
	OnError       func(error)
	MaxConcurrent int
	QueueSize     int
	errorMu       sync.Mutex
}

// Serve handles DHCPv4 packets until the context is cancelled or the socket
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
		err := errors.New("dhcpv4: context, packet connection, and handler are required")
		signalReady(err)
		return err
	}
	serveCtx, cancel := context.WithCancel(ctx)
	stopClose := context.AfterFunc(serveCtx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		_ = conn.Close()
	}()
	var packetInfo *ipv4.PacketConn
	if _, ok := conn.(*net.UDPConn); ok {
		if err := enableDHCPv4Broadcast(conn); err != nil {
			cancel()
			serveErr := fmt.Errorf("dhcpv4: enable broadcast replies: %w", err)
			signalReady(serveErr)
			return serveErr
		}
		packetInfo = ipv4.NewPacketConn(conn)
		if err := packetInfo.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); err != nil {
			cancel()
			serveErr := fmt.Errorf("dhcpv4: enable destination and interface metadata: %w", err)
			signalReady(serveErr)
			return serveErr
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
		destinationIP  net.IP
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
	buffer := make([]byte, maxPacketSize)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			if serveCtx.Err() != nil {
				return nil
			}
			return fmt.Errorf("dhcpv4: set read deadline: %w", err)
		}
		var length int
		var peer net.Addr
		var destinationIP net.IP
		interfaceIndex := 0
		var err error
		if packetInfo != nil {
			var control *ipv4.ControlMessage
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
			return fmt.Errorf("dhcpv4: receive packet: %w", err)
		}
		item := datagram{packet: append([]byte(nil), buffer[:length]...), peer: clonePeer(peer), destinationIP: destinationIP, interfaceIndex: interfaceIndex}
		select {
		case queue <- item:
		default:
			s.reportError(errors.New("dhcpv4: request queue is full"))
		}
	}
}

func packetDestinationMetadata(control *ipv4.ControlMessage) (net.IP, int) {
	if control == nil {
		return nil, 0
	}
	return append(net.IP(nil), control.Dst.To4()...), control.IfIndex
}

func (s *Server) handleDatagram(ctx context.Context, conn net.PacketConn, peer net.Addr, wire []byte, destinationIP net.IP, interfaceIndex int) {
	request, err := ParsePacket(wire)
	if err != nil || request.Op != BOOTPRequest {
		s.reportError(errors.New("dhcpv4: malformed or unsupported request"))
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

func clonePeer(peer net.Addr) net.Addr {
	switch address := peer.(type) {
	case *net.UDPAddr:
		copy := *address
		copy.IP = append(net.IP(nil), address.IP...)
		return &copy
	case *net.IPAddr:
		copy := *address
		copy.IP = append(net.IP(nil), address.IP...)
		return &copy
	default:
		return peer
	}
}

func (s *Server) process(ctx context.Context, conn net.PacketConn, peer net.Addr, request Packet) error {
	return s.processWithMetadata(ctx, conn, peer, request, listenerAddress(conn.LocalAddr()), 0)
}

func (s *Server) processWithMetadata(ctx context.Context, conn net.PacketConn, peer net.Addr, request Packet, destinationIP net.IP, interfaceIndex int) error {
	if _, err := request.MessageType(); err != nil {
		return nil
	}
	peerIP, peerPort := peerAddress(peer)
	response, err := s.Handler(ctx, Request{
		Packet: clonePacket(request), PeerIP: peerIP, PeerPort: peerPort,
		LocalIP: listenerAddress(conn.LocalAddr()), DestinationIP: append(net.IP(nil), destinationIP...), InterfaceIndex: interfaceIndex,
	})
	if err != nil || response == nil {
		return err
	}
	responseType, err := response.MessageType()
	if err != nil || responseType != 2 && responseType != 5 && responseType != 6 {
		return errors.New("dhcpv4: handler returned an invalid response message type")
	}
	response.Op = BOOTPReply
	response.HType = request.HType
	response.HLen = request.HLen
	response.XID = request.XID
	response.Secs = request.Secs
	response.Flags = request.Flags
	if responseType != 6 {
		response.CIAddr = append(net.IP(nil), request.CIAddr...)
	}
	response.GIAddr = append(net.IP(nil), request.GIAddr...)
	response.CHAddr = append([]byte(nil), request.CHAddr...)
	wire, err := MarshalPacket(*response)
	if err != nil {
		return fmt.Errorf("dhcpv4: encode response: %w", err)
	}
	if _, err := conn.WriteTo(wire, responseTarget(request, *response)); err != nil {
		return fmt.Errorf("dhcpv4: send response: %w", err)
	}
	return nil
}

func listenerAddress(address net.Addr) net.IP {
	switch local := address.(type) {
	case *net.UDPAddr:
		if local.IP == nil || local.IP.IsUnspecified() {
			return nil
		}
		return append(net.IP(nil), local.IP...)
	case *net.IPAddr:
		if local.IP == nil || local.IP.IsUnspecified() {
			return nil
		}
		return append(net.IP(nil), local.IP...)
	default:
		return nil
	}
}

func clonePacket(packet Packet) Packet {
	packet.CIAddr = append(net.IP(nil), packet.CIAddr...)
	packet.YIAddr = append(net.IP(nil), packet.YIAddr...)
	packet.SIAddr = append(net.IP(nil), packet.SIAddr...)
	packet.GIAddr = append(net.IP(nil), packet.GIAddr...)
	packet.CHAddr = append([]byte(nil), packet.CHAddr...)
	packet.SName = append([]byte(nil), packet.SName...)
	packet.File = append([]byte(nil), packet.File...)
	options := make(map[byte][]byte, len(packet.Options))
	for code, value := range packet.Options {
		options[code] = append([]byte(nil), value...)
	}
	packet.Options = options
	return packet
}

func peerAddress(peer net.Addr) (net.IP, int) {
	if peer == nil {
		return nil, 0
	}
	switch address := peer.(type) {
	case *net.UDPAddr:
		return append(net.IP(nil), address.IP.To4()...), address.Port
	case *net.IPAddr:
		return append(net.IP(nil), address.IP.To4()...), 0
	default:
		host, port, err := net.SplitHostPort(peer.String())
		if err != nil {
			return nil, 0
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			return nil, 0
		}
		parsedPort, err := strconv.Atoi(port)
		if err != nil {
			return nil, 0
		}
		return append(net.IP(nil), ip.To4()...), parsedPort
	}
}

func responseTarget(request, response Packet) net.Addr {
	if !isIPv4Zero(request.GIAddr) {
		return &net.UDPAddr{IP: append(net.IP(nil), request.GIAddr.To4()...), Port: DHCPServerPort}
	}
	responseType, _ := response.MessageType()
	if responseType == 6 {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: DHCPClientPort}
	}
	if !isIPv4Zero(request.CIAddr) {
		return &net.UDPAddr{IP: append(net.IP(nil), request.CIAddr.To4()...), Port: DHCPClientPort}
	}
	if request.Flags&BroadcastFlag != 0 || response.YIAddr.To4() == nil {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: DHCPClientPort}
	}
	return &net.UDPAddr{IP: append(net.IP(nil), response.YIAddr.To4()...), Port: DHCPClientPort}
}

func isIPv4Zero(address net.IP) bool {
	ip := address.To4()
	return ip == nil || ip.Equal(net.IPv4zero)
}
