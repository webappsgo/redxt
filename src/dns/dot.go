package dns

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	mdns "github.com/miekg/dns"
)

// DoTService serves RFC 7858 DNS messages over a dedicated TLS listener.
type DoTService struct {
	server *mdns.Server
	// Errors carries listener failures to the startup lifecycle.
	Errors chan error
	wg     sync.WaitGroup
}

// StartDoT binds a DNS-over-TLS listener using the certificate provider shared
// with HTTPS. TLS is cloned so DoT advertises its own ALPN without mutating the
// HTTP listener's configuration.
func StartDoT(address string, port int, handler mdns.Handler, tlsConfig *tls.Config) (*DoTService, error) {
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if tlsConfig == nil {
		return nil, errors.New("dns: TLS configuration is required")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("dns: invalid DoT listener port %d", port)
	}
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns: bind DoT listener %s: %w", addr, err)
	}
	return StartDoTWithListener(listener, handler, tlsConfig)
}

// StartDoTWithListener serves DNS-over-TLS on a socket bound during the
// privileged startup phase. Ownership of the listener transfers to service.
func StartDoTWithListener(listener net.Listener, handler mdns.Handler, tlsConfig *tls.Config) (*DoTService, error) {
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if listener == nil {
		return nil, errors.New("dns: DoT listener is required")
	}
	if tlsConfig == nil {
		return nil, errors.New("dns: TLS configuration is required")
	}
	config := tlsConfig.Clone()
	if config.MinVersion < tls.VersionTLS12 {
		config.MinVersion = tls.VersionTLS12
	}
	config.NextProtos = []string{"dot"}
	config.ClientAuth = tls.RequestClientCert
	listener = &dotCredentialListener{Listener: tls.NewListener(listener, config)}

	started := make(chan struct{}, 1)
	service := &DoTService{Errors: make(chan error, 1)}
	service.server = &mdns.Server{
		Listener:       listener,
		Handler:        handler,
		DecorateReader: captureDNSReader,
		NotifyStartedFunc: func() {
			started <- struct{}{}
		},
	}
	service.wg.Add(1)
	go func() {
		defer service.wg.Done()
		if err := service.server.ActivateAndServe(); err != nil {
			service.Errors <- err
		}
	}()

	select {
	case <-started:
		return service, nil
	case err := <-service.Errors:
		_ = listener.Close()
		service.wg.Wait()
		return nil, fmt.Errorf("dns: start DoT listener: %w", err)
	}
}

type dotCredentialListener struct{ net.Listener }

func (l *dotCredentialListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("dns: DoT listener did not return a TLS connection")
	}
	return &dotCredentialConn{Conn: tlsConn}, nil
}

type dotCredentialConn struct {
	*tls.Conn
	handshake    sync.Once
	handshakeErr error
	remote       net.Addr
}

func (c *dotCredentialConn) Read(buffer []byte) (int, error) {
	c.handshake.Do(func() {
		c.handshakeErr = c.Handshake()
		if c.handshakeErr == nil {
			state := c.ConnectionState()
			remote := c.Conn.RemoteAddr()
			fingerprint := ""
			if len(state.PeerCertificates) > 0 {
				digest := sha256.Sum256(state.PeerCertificates[0].Raw)
				fingerprint = hex.EncodeToString(digest[:])
			}
			c.remote = dotCredentialAddr{Addr: remote, fingerprint: fingerprint}
		}
	})
	if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}
	return c.Conn.Read(buffer)
}

func (c *dotCredentialConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

type dotCredentialAddr struct {
	net.Addr
	fingerprint string
}

func (a dotCredentialAddr) DNSCredentialFingerprint() string { return a.fingerprint }
func (dotCredentialAddr) DNSAuditTransport() string          { return "dot" }

// Shutdown stops the listener and waits for its DNS query loop.
func (s *DoTService) Shutdown() error {
	if s == nil || s.server == nil {
		return nil
	}
	err := s.server.Shutdown()
	s.wg.Wait()
	return err
}
