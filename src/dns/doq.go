package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
)

const doqProtocolError quic.ApplicationErrorCode = 2

// DoQService serves RFC 9250 DNS messages over a dedicated QUIC listener.
type DoQService struct {
	listener *quic.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	conns    map[*quic.Conn]struct{}
	closing  bool
	Errors   chan error
	wg       sync.WaitGroup
}

// StartDoQ binds a DNS-over-QUIC listener using the certificate provider
// shared with HTTPS. It uses TLS 1.3 and the RFC 9250 "doq" ALPN token.
func StartDoQ(address string, port int, handler mdns.Handler, tlsConfig *tls.Config) (*DoQService, error) {
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if tlsConfig == nil {
		return nil, errors.New("dns: TLS configuration is required")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("dns: invalid DoQ listener port %d", port)
	}
	config := tlsConfig.Clone()
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{"doq"}
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	packetConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns: bind DoQ listener %s: %w", addr, err)
	}
	return StartDoQWithPacketConn(packetConn, handler, config)
}

// StartDoQWithPacketConn serves DNS-over-QUIC on a packet socket bound during
// the privileged startup phase. Ownership of the socket transfers to service.
func StartDoQWithPacketConn(packetConn net.PacketConn, handler mdns.Handler, tlsConfig *tls.Config) (*DoQService, error) {
	if packetConn == nil {
		return nil, errors.New("dns: DoQ packet connection is required")
	}
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if tlsConfig == nil {
		return nil, errors.New("dns: TLS configuration is required")
	}
	config := tlsConfig.Clone()
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{"doq"}
	listener, err := quic.Listen(packetConn, config, &quic.Config{
		HandshakeIdleTimeout:  10 * time.Second,
		MaxIdleTimeout:        2 * time.Minute,
		MaxIncomingStreams:    100,
		MaxIncomingUniStreams: -1,
	})
	if err != nil {
		_ = packetConn.Close()
		return nil, fmt.Errorf("dns: start DoQ listener: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	service := &DoQService{
		listener: listener,
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(map[*quic.Conn]struct{}),
		Errors:   make(chan error, 1),
	}
	service.wg.Add(1)
	go service.accept(handler)
	return service, nil
}

func (s *DoQService) accept(handler mdns.Handler) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept(s.ctx)
		if err != nil {
			s.mu.Lock()
			closing := s.closing
			s.mu.Unlock()
			if !closing {
				s.Errors <- fmt.Errorf("dns: accept DoQ connection: %w", err)
			}
			return
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			_ = conn.CloseWithError(0, "server shutting down")
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(conn, handler)
	}
}

func (s *DoQService) serveConn(conn *quic.Conn, handler mdns.Handler) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.CloseWithError(0, "connection complete")
	}()
	for {
		stream, err := conn.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			serveDoQStream(conn, stream, handler)
		}()
	}
}

func serveDoQStream(conn *quic.Conn, stream *quic.Stream, handler mdns.Handler) {
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	var length [2]byte
	if _, err := io.ReadFull(stream, length[:]); err != nil {
		_ = conn.CloseWithError(doqProtocolError, "invalid DNS message framing")
		return
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size == 0 {
		_ = conn.CloseWithError(doqProtocolError, "empty DNS message")
		return
	}
	packet := make([]byte, size)
	if _, err := io.ReadFull(stream, packet); err != nil {
		_ = conn.CloseWithError(doqProtocolError, "truncated DNS message")
		return
	}
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n != 0 || err != io.EOF {
		_ = conn.CloseWithError(doqProtocolError, "DNS query stream must end after one message")
		return
	}
	request := new(mdns.Msg)
	if err := request.Unpack(packet); err != nil || request.Response {
		_ = conn.CloseWithError(doqProtocolError, "invalid DNS query")
		return
	}
	writer := &doqResponseWriter{conn: conn, stream: stream}
	handler.ServeDNS(writer, request)
	_ = stream.Close()
}

// Shutdown closes active QUIC connections and waits for listener goroutines.
func (s *DoQService) Shutdown() error {
	if s == nil || s.listener == nil {
		return nil
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		s.wg.Wait()
		return nil
	}
	s.closing = true
	conns := make([]*quic.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	s.cancel()
	err := s.listener.Close()
	for _, conn := range conns {
		_ = conn.CloseWithError(0, "server shutting down")
	}
	s.wg.Wait()
	return err
}

type doqResponseWriter struct {
	conn   *quic.Conn
	stream *quic.Stream
}

func (w *doqResponseWriter) LocalAddr() net.Addr     { return w.conn.LocalAddr() }
func (w *doqResponseWriter) RemoteAddr() net.Addr    { return w.conn.RemoteAddr() }
func (*doqResponseWriter) DNSAuditTransport() string { return "doq" }
func (w *doqResponseWriter) ConnectionState() *tls.ConnectionState {
	state := w.conn.ConnectionState().TLS
	return &state
}
func (w *doqResponseWriter) Close() error        { return w.stream.Close() }
func (w *doqResponseWriter) TsigStatus() error   { return nil }
func (w *doqResponseWriter) TsigTimersOnly(bool) {}
func (w *doqResponseWriter) Hijack()             {}

func (w *doqResponseWriter) WriteMsg(message *mdns.Msg) error {
	packet, err := message.Pack()
	if err != nil {
		return err
	}
	return w.writePacket(packet)
}

func (w *doqResponseWriter) Write(packet []byte) (int, error) {
	if err := w.writePacket(packet); err != nil {
		return 0, err
	}
	return len(packet), nil
}

func (w *doqResponseWriter) writePacket(packet []byte) error {
	if len(packet) == 0 || len(packet) > 65535 {
		return fmt.Errorf("dns: DoQ response size %d is outside the DNS message limit", len(packet))
	}
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(packet)))
	if _, err := w.stream.Write(length[:]); err != nil {
		return err
	}
	_, err := w.stream.Write(packet)
	return err
}
