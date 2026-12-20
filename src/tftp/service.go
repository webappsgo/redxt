package tftp

import (
	"context"
	"errors"
	"net"
)

// Service owns a running TFTP server, its UDP listener, and its asset root.
type Service struct {
	Errors chan error
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	server *Server
}

// Start serves TFTP requests on listener until ctx is cancelled. Ownership of
// listener transfers to the returned service.
func Start(ctx context.Context, listener net.PacketConn, server *Server) (*Service, error) {
	if ctx == nil || listener == nil || server == nil || server.Assets == nil {
		return nil, errors.New("tftp: context, listener and asset-backed server are required")
	}
	serviceCtx, cancel := context.WithCancel(ctx)
	if server.policyState == nil {
		server.policyState = &policyState{}
	}
	service := &Service{Errors: make(chan error, 1), cancel: cancel, done: make(chan struct{}), server: server}
	go func() {
		serveErr := server.Serve(serviceCtx, listener)
		service.err = errors.Join(serveErr, server.Assets.Close())
		if service.err != nil {
			service.Errors <- service.err
		}
		close(service.done)
	}()
	return service, nil
}

// SetPolicy applies a validated source policy to the live listener.
func (s *Service) SetPolicy(policy SourcePolicy) {
	if s != nil && s.server != nil {
		s.server.SetPolicy(policy)
	}
}

// Shutdown cancels active transfers, closes the listener, and waits for Serve.
func (s *Service) Shutdown() error {
	if s == nil {
		return nil
	}
	s.cancel()
	<-s.done
	return s.err
}
