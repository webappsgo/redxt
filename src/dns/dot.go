package dns

import (
	"crypto/tls"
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
	listener = tls.NewListener(listener, config)

	started := make(chan struct{}, 1)
	service := &DoTService{Errors: make(chan error, 1)}
	service.server = &mdns.Server{
		Listener: listener,
		Handler:  handler,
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

// Shutdown stops the listener and waits for its DNS query loop.
func (s *DoTService) Shutdown() error {
	if s == nil || s.server == nil {
		return nil
	}
	err := s.server.Shutdown()
	s.wg.Wait()
	return err
}
