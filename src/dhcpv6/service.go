package dhcpv6

import (
	"context"
	"errors"
	"net"
)

// Service owns a running DHCPv6 server and its UDP listener.
type Service struct {
	Errors chan error
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// Start transfers ownership of listener to a DHCPv6 server until ctx ends.
func Start(ctx context.Context, listener net.PacketConn, server *Server) (*Service, error) {
	if ctx == nil || listener == nil || server == nil || server.Handler == nil {
		return nil, errors.New("dhcpv6: context, packet connection, and handler are required")
	}
	serviceCtx, cancel := context.WithCancel(ctx)
	service := &Service{Errors: make(chan error, 1), cancel: cancel, done: make(chan struct{})}
	ready := make(chan error, 1)
	go func() {
		service.err = server.serve(serviceCtx, listener, ready)
		if service.err != nil {
			service.Errors <- service.err
		}
		close(service.done)
	}()
	if err := <-ready; err != nil {
		cancel()
		<-service.done
		return nil, err
	}
	return service, nil
}

// Shutdown cancels the server, closes its listener, and waits for Serve.
func (s *Service) Shutdown() error {
	if s == nil {
		return nil
	}
	s.cancel()
	<-s.done
	return s.err
}
