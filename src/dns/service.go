package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// Service serves Do53 over both UDP and TCP on one address and port.
type Service struct {
	udp *mdns.Server
	tcp *mdns.Server
	// Errors carries non-shutdown listener failures to startup.Run.
	Errors chan error
	wg     sync.WaitGroup
}

var receivedDNSWire = struct {
	sync.Mutex
	messages map[string]receivedDNSMessage
}{messages: make(map[string]receivedDNSMessage)}

type receivedDNSMessage struct {
	wire     []byte
	received time.Time
}

func receivedDNSKey(remote net.Addr, id uint16) string {
	if remote == nil {
		return ""
	}
	return net.JoinHostPort(remote.String(), strconv.Itoa(int(id)))
}

func rememberReceivedDNSWire(remote net.Addr, wire []byte) {
	if remote == nil || len(wire) < 12 {
		return
	}
	now := time.Now()
	key := receivedDNSKey(remote, binary.BigEndian.Uint16(wire[:2]))
	receivedDNSWire.Lock()
	defer receivedDNSWire.Unlock()
	if len(receivedDNSWire.messages) >= 4096 {
		for storedKey, message := range receivedDNSWire.messages {
			if now.Sub(message.received) > 30*time.Second {
				delete(receivedDNSWire.messages, storedKey)
			}
		}
		if len(receivedDNSWire.messages) >= 4096 {
			if _, exists := receivedDNSWire.messages[key]; !exists {
				return
			}
		}
	}
	receivedDNSWire.messages[key] = receivedDNSMessage{wire: append([]byte(nil), wire...), received: now}
}

func takeReceivedDNSWire(remote net.Addr, id uint16) []byte {
	key := receivedDNSKey(remote, id)
	receivedDNSWire.Lock()
	defer receivedDNSWire.Unlock()
	message, ok := receivedDNSWire.messages[key]
	if !ok {
		return nil
	}
	delete(receivedDNSWire.messages, key)
	if time.Since(message.received) > 30*time.Second {
		return nil
	}
	return message.wire
}

func captureDNSReader(reader mdns.Reader) mdns.Reader {
	return &wireCapturingReader{Reader: reader}
}

type wireCapturingReader struct{ mdns.Reader }

func (r *wireCapturingReader) ReadTCP(conn net.Conn, timeout time.Duration) ([]byte, error) {
	wire, err := r.Reader.ReadTCP(conn, timeout)
	if err == nil {
		rememberReceivedDNSWire(conn.RemoteAddr(), wire)
	}
	return wire, err
}

func (r *wireCapturingReader) ReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *mdns.SessionUDP, error) {
	wire, session, err := r.Reader.ReadUDP(conn, timeout)
	if err == nil && session != nil {
		rememberReceivedDNSWire(session.RemoteAddr(), wire)
	}
	return wire, session, err
}

func (r *wireCapturingReader) ReadPacketConn(conn net.PacketConn, timeout time.Duration) ([]byte, net.Addr, error) {
	wire, remote, err := r.Reader.(mdns.PacketConnReader).ReadPacketConn(conn, timeout)
	if err == nil {
		rememberReceivedDNSWire(remote, wire)
	}
	return wire, remote, err
}

// StartDo53 binds both standard DNS transports before returning. A bind
// failure closes any socket already opened, so startup cannot report ready
// with only half of the core DNS service available.
func StartDo53(address string, port int, handler mdns.Handler, providers ...mdns.TsigProvider) (*Service, error) {
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("dns: invalid listener port %d", port)
	}
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	packetConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns: bind UDP listener %s: %w", addr, err)
	}
	tcpListener, err := net.Listen("tcp", addr)
	if err != nil {
		_ = packetConn.Close()
		return nil, fmt.Errorf("dns: bind TCP listener %s: %w", addr, err)
	}
	return StartDo53WithListeners(packetConn, tcpListener, handler, providers...)
}

// StartDo53WithListeners serves the DNS handler on sockets bound during the
// privileged startup phase. Ownership of both sockets transfers to Service.
func StartDo53WithListeners(packetConn net.PacketConn, tcpListener net.Listener, handler mdns.Handler, providers ...mdns.TsigProvider) (*Service, error) {
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if packetConn == nil || tcpListener == nil {
		return nil, errors.New("dns: UDP and TCP listeners are required")
	}
	if len(providers) > 1 {
		return nil, errors.New("dns: at most one TSIG provider may be configured")
	}
	var provider mdns.TsigProvider
	if len(providers) == 1 {
		provider = providers[0]
	}

	started := make(chan struct{}, 2)
	service := &Service{Errors: make(chan error, 2)}
	service.udp = &mdns.Server{
		PacketConn:     packetConn,
		Handler:        handler,
		UDPSize:        mdns.DefaultMsgSize,
		TsigProvider:   provider,
		MsgAcceptFunc:  acceptDo53Message,
		DecorateReader: captureDNSReader,
		NotifyStartedFunc: func() {
			started <- struct{}{}
		},
	}
	service.tcp = &mdns.Server{
		Listener:       tcpListener,
		Handler:        handler,
		TsigProvider:   provider,
		MsgAcceptFunc:  acceptDo53Message,
		DecorateReader: captureDNSReader,
		NotifyStartedFunc: func() {
			started <- struct{}{}
		},
	}

	for _, server := range []*mdns.Server{service.udp, service.tcp} {
		service.wg.Add(1)
		go func() {
			defer service.wg.Done()
			if err := server.ActivateAndServe(); err != nil {
				service.Errors <- err
			}
		}()
	}

	for range 2 {
		select {
		case <-started:
		case err := <-service.Errors:
			_ = packetConn.Close()
			_ = tcpListener.Close()
			service.wg.Wait()
			return nil, fmt.Errorf("dns: start Do53 listener: %w", err)
		}
	}
	return service, nil
}

func acceptDo53Message(header mdns.Header) mdns.MsgAcceptAction {
	opcode := int(header.Bits>>11) & 0xF
	if opcode != mdns.OpcodeUpdate {
		return mdns.DefaultMsgAcceptFunc(header)
	}
	if header.Bits&0x8000 != 0 {
		return mdns.MsgIgnore
	}
	if header.Qdcount != 1 {
		return mdns.MsgReject
	}
	return mdns.MsgAccept
}

// Shutdown stops the UDP and TCP listeners and waits for their query loops.
func (s *Service) Shutdown() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.udp != nil {
		if err := s.udp.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.tcp != nil {
		if err := s.tcp.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	s.wg.Wait()
	return errors.Join(errs...)
}
