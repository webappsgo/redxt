package startup

import (
	"context"
	"errors"

	"github.com/webappsgo/redxt/src/overlay"
)

// startOverlays brings up the AI.md PART 32 overlay networks. It runs
// after the HTTP server so both can share the composed router through
// ServeExtra, and before the scheduler so tor_health and i2p_health have
// something to check.
//
// Neither network can fail startup. Tor is required in the sense that it
// is never a toggle — it comes up whenever a tor binary exists — but a
// host without one is a perfectly valid deployment, and an overlay that
// cannot start must not take the clearnet server down with it.
func (s *Server) startOverlays(ctx context.Context) {
	overlayCtx, cancel := context.WithCancel(ctx)
	s.overlayMu.Lock()
	s.overlayCancel = cancel
	s.overlayMu.Unlock()
	s.startTor(overlayCtx)
	s.startI2P(overlayCtx)
}

// startTor implements PART 32.1. The hidden service has no enable
// switch: if a tor binary is found it runs, and the only thing that
// stops it is the absence of one. It is app-scoped — the torrc this
// build generates publishes a single hidden service and never relays,
// exits, or proxies for anyone else.
func (s *Server) startTor(ctx context.Context) {
	if !overlay.TorBinaryAvailable(&s.Config.Server.Tor) {
		s.setTorState("disabled")
		s.Log.Infof("Tor binary not found, hidden service disabled")
		return
	}
	manager := overlay.NewTorManager(ctx, &s.Config.Server.Tor, s.Paths, s.Log)
	s.overlayMu.Lock()
	s.Tor = manager
	s.torState = "starting"
	s.overlayWG.Add(1)
	s.overlayMu.Unlock()
	go func() {
		defer s.overlayWG.Done()
		s.runTor(ctx, manager)
	}()
}

func (s *Server) runTor(ctx context.Context, manager *overlay.TorManager) {
	if err := manager.Start(); err != nil {
		if ctx.Err() != nil {
			return
		}
		s.setTorState("error")
		s.Log.Warnf("Tor hidden service is unavailable: %v", err)
		return
	}
	service := manager.Service()
	if service == nil {
		s.setTorState("error")
		s.Log.Warnf("Tor hidden service did not create a service")
		return
	}
	listener, err := overlay.NewTorBackendListener(service.BackendPort())
	if err != nil {
		s.setTorState("error")
		s.Log.Warnf("Tor backend listener: %v", err)
		return
	}
	if s.HTTP == nil {
		_ = listener.Close()
		s.setTorState("error")
		s.Log.Warnf("Tor backend listener has no HTTP server")
		return
	}
	s.HTTP.ServeExtra(listener, "Tor")
	address := service.OnionAddress()
	if address == "" {
		s.setTorState("error")
		s.Log.Warnf("Tor hidden service did not publish an address")
		return
	}
	s.setTorState("running")
	s.Log.Infof("Tor hidden service available at http://%s", address)
}

// startI2P implements PART 32.2. The eepsite is opt-in and stays off
// until server.i2p.enabled resolves true, which defaults on only in an
// application container and remains off on hosts and in VMs.
func (s *Server) startI2P(ctx context.Context) {
	if !s.Config.Server.I2P.Enabled {
		s.setI2PState("disabled")
		return
	}
	manager := overlay.NewI2PManager(ctx, &s.Config.Server.I2P, s.Paths, s.Log)
	s.overlayMu.Lock()
	s.I2P = manager
	s.i2pState = "starting"
	s.overlayWG.Add(1)
	s.overlayMu.Unlock()
	go func() {
		defer s.overlayWG.Done()
		s.runI2P(ctx, manager)
	}()
}

func (s *Server) runI2P(ctx context.Context, manager *overlay.I2PManager) {
	if err := manager.Start(); err != nil {
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, overlay.ErrI2PNoProvider) {
			s.overlayMu.Lock()
			if s.I2P == manager {
				s.I2P = nil
			}
			s.i2pState = "no_provider"
			s.overlayMu.Unlock()
			s.Log.Infof("I2P eepsite disabled because no provider is available")
			return
		}
		s.setI2PState("error")
		s.Log.Warnf("I2P eepsite is enabled but did not start: %v", err)
		return
	}
	service := manager.Service()
	if service == nil {
		s.setI2PState("error")
		s.Log.Warnf("I2P eepsite did not create a service")
		return
	}
	listener, err := overlay.NewI2PBackendListener(service.BackendPort())
	if err != nil {
		s.setI2PState("error")
		s.Log.Warnf("I2P backend listener: %v", err)
		return
	}
	if s.HTTP == nil {
		_ = listener.Close()
		s.setI2PState("error")
		s.Log.Warnf("I2P backend listener has no HTTP server")
		return
	}
	s.HTTP.ServeExtra(listener, "I2P")
	address := service.EepsiteAddress()
	if address == "" {
		s.setI2PState("error")
		s.Log.Warnf("I2P eepsite did not publish an address")
		return
	}
	s.setI2PState("running")
	s.Log.Infof("I2P eepsite available at http://%s", address)
}

func (s *Server) setTorState(state string) {
	s.overlayMu.Lock()
	s.torState = state
	s.overlayMu.Unlock()
}

func (s *Server) setI2PState(state string) {
	s.overlayMu.Lock()
	s.i2pState = state
	s.overlayMu.Unlock()
}

func (s *Server) overlaySnapshot() (*overlay.TorManager, *overlay.I2PManager, string, string) {
	s.overlayMu.RLock()
	defer s.overlayMu.RUnlock()
	torState, i2pState := s.torState, s.i2pState
	if torState == "" {
		torState = "disabled"
	}
	if i2pState == "" {
		i2pState = "disabled"
	}
	return s.Tor, s.I2P, torState, i2pState
}

func (s *Server) overlayAddresses() (string, string) {
	tor, i2p, _, _ := s.overlaySnapshot()
	var onion, eepsite string
	if tor != nil {
		onion = tor.OnionAddress()
	}
	if i2p != nil {
		eepsite = i2p.EepsiteAddress()
	}
	return onion, eepsite
}

// stopOverlays closes both overlay networks. Tor goes first: it is the
// one that always exists when either does, and a client mid-request on
// the hidden service should lose the overlay before the clearnet
// listeners underneath it disappear.
func (s *Server) stopOverlays() []error {
	var errs []error
	s.overlayMu.Lock()
	tor, i2p := s.Tor, s.I2P
	cancel := s.overlayCancel
	s.overlayCancel = nil
	s.overlayMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.overlayWG.Wait()
	if tor != nil {
		errs = append(errs, tor.Close())
	}
	if i2p != nil {
		errs = append(errs, i2p.Close())
	}
	s.overlayMu.Lock()
	s.Tor, s.I2P = nil, nil
	s.torState, s.i2pState = "disabled", "disabled"
	s.overlayMu.Unlock()
	return errs
}

// torHealth is the scheduler handler for PART 19's tor_health task. The
// manager's own monitor restarts a dead process; this task is what makes
// a failure visible in scheduler_history to an operator who is not
// watching the log.
func (s *Server) torHealth(ctx context.Context) error {
	tor, _, state, _ := s.overlaySnapshot()
	if tor == nil {
		return nil
	}
	service := tor.Service()
	if service == nil {
		if state == "error" {
			return errors.New("tor hidden service unavailable")
		}
		return nil
	}
	return service.HealthCheck(ctx)
}

// i2pHealth is the scheduler handler for PART 19's i2p_health task.
func (s *Server) i2pHealth(ctx context.Context) error {
	_, i2p, _, state := s.overlaySnapshot()
	if i2p == nil {
		return nil
	}
	service := i2p.Service()
	if service == nil {
		if state == "error" {
			return errors.New("i2p eepsite unavailable")
		}
		return nil
	}
	return service.HealthCheck(ctx)
}
