package startup

import (
	"context"
	"time"

	"github.com/webappsgo/redxt/src/urlvars"
)

const publicIPRefreshTimeout = 20 * time.Second

func (s *Server) startInitialPublicIPRefresh(parent context.Context) {
	task, exists := s.Config.Server.Scheduler.Tasks["public_ip_refresh"]
	if !exists || !task.Enabled || s.URLVars == nil {
		return
	}
	refreshContext, cancel := context.WithCancel(parent)
	s.publicIPRefreshCancel = cancel
	s.publicIPRefreshWG.Add(1)
	go func() {
		defer s.publicIPRefreshWG.Done()
		if err := s.refreshPublicIPs(refreshContext); err != nil && s.Log != nil {
			s.Log.Warnf("Initial public IP detection did not complete: %v", err)
		}
	}()
}

func (s *Server) refreshPublicIPs(parent context.Context) error {
	if s.URLVars == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, publicIPRefreshTimeout)
	defer cancel()
	ipv4, ipv6 := urlvars.DiscoverPublicIPs(ctx)
	s.URLVars.SetPublicIPs(ipv4, ipv6)
	return ctx.Err()
}
