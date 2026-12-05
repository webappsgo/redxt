package dns

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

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

// StartDo53 binds both standard DNS transports before returning. A bind
// failure closes any socket already opened, so startup cannot report ready
// with only half of the core DNS service available.
func StartDo53(address string, port int, handler mdns.Handler) (*Service, error) {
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
	return StartDo53WithListeners(packetConn, tcpListener, handler)
}

// StartDo53WithListeners serves the DNS handler on sockets bound during the
// privileged startup phase. Ownership of both sockets transfers to Service.
func StartDo53WithListeners(packetConn net.PacketConn, tcpListener net.Listener, handler mdns.Handler) (*Service, error) {
	if handler == nil {
		return nil, errors.New("dns: query handler is required")
	}
	if packetConn == nil || tcpListener == nil {
		return nil, errors.New("dns: UDP and TCP listeners are required")
	}

	started := make(chan struct{}, 2)
	service := &Service{Errors: make(chan error, 2)}
	service.udp = &mdns.Server{
		PacketConn: packetConn,
		Handler:    handler,
		NotifyStartedFunc: func() {
			started <- struct{}{}
		},
	}
	service.tcp = &mdns.Server{
		Listener: tcpListener,
		Handler:  handler,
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
