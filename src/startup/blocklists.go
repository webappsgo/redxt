package startup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
)

var blocklistHealthManagers sync.Map

// startBlocklists loads the last-good sources before HTTP middleware is built.
// Missing sources download in the background so first-run network failures
// never hold server readiness.
func (s *Server) startBlocklists(parent context.Context) {
	manager, err := blocklist.NewManager(s.Paths.Data, nil, s.trustedProxyPrefixes())
	if err != nil {
		s.Log.Warnf("Blocklist manager unavailable: %v", err)
		return
	}
	s.Blocklists = manager
	manager.SetSourceGoneWarning(func(source blocklist.Source, status int) {
		if s.Log != nil {
			s.Log.Warnf("Data source %s is gone: HTTP %d for %s", source.ID, status, source.RedactedURL())
		}
	})
	snapshot := s.reloadBlocklistConfiguration()
	if !s.Config.Server.Security.Blocklists.Enabled {
		return
	}

	needsInitialLoad := false
	statuses := make(map[string]blocklist.SourceStatus)
	for _, status := range snapshot.Status() {
		statuses[status.ID] = status
	}
	for _, source := range s.blocklistSources {
		status := statuses[source.ID]
		if source.Enabled && (!status.Loaded || s.Config.Server.Security.Blocklists.AutoUpdate && status.Stale) {
			needsInitialLoad = true
			break
		}
	}
	if !needsInitialLoad {
		return
	}
	updateContext, cancel := context.WithCancel(parent)
	s.blocklistUpdateCancel = cancel
	s.blocklistUpdateWG.Add(1)
	go func() {
		defer s.blocklistUpdateWG.Done()
		ctx, timeoutCancel := context.WithTimeout(updateContext, 30*time.Minute)
		defer timeoutCancel()
		if err := s.refreshBlocklists(ctx, false); err != nil {
			s.Log.Warnf("Initial blocklist update did not complete: %v", err)
		}
		s.refreshHealthSnapshot(ctx)
	}()
}

func (s *Server) reloadBlocklistConfiguration() *blocklist.Snapshot {
	if s.Blocklists == nil {
		return nil
	}
	settings := s.Config.Server.Security.Blocklists
	sources := configuredBlocklists(settings)
	s.blocklistMu.Lock()
	previous := append([]blocklist.Source(nil), s.blocklistSources...)
	s.blocklistSources = sources
	var snapshot *blocklist.Snapshot
	if settings.Enabled {
		snapshot = s.Blocklists.Load(sources)
	} else {
		s.Blocklists.Clear()
		snapshot = s.Blocklists.Current()
	}
	s.blocklistMu.Unlock()

	wanted := make(map[string]bool)
	if settings.Enabled {
		for _, source := range sources {
			if source.Enabled {
				wanted[source.ID] = true
			}
		}
	}
	for _, source := range previous {
		if !wanted[source.ID] {
			health.Unregister("blocklist_" + source.ID)
			blocklistHealthManagers.Delete(source.ID)
		}
	}
	for id := range wanted {
		blocklistHealthManagers.Store(id, s.Blocklists)
		key := "blocklist_" + id
		checkID := id
		if err := health.Register(key, false, func() string {
			value, ok := blocklistHealthManagers.Load(checkID)
			if !ok {
				return health.CheckDegraded
			}
			manager, ok := value.(*blocklist.Manager)
			if !ok || manager.Current() == nil {
				return health.CheckDegraded
			}
			for _, status := range manager.Current().Status() {
				if status.ID == checkID {
					if status.Loaded && !status.Stale {
						return health.CheckOK
					}
				}
			}
			return health.CheckDegraded
		}); err != nil && !strings.Contains(err.Error(), "already registered") && s.Log != nil {
			s.Log.Warnf("Registering blocklist health check %s: %v", key, err)
		}
	}
	health.RefreshRegistered()
	return snapshot
}

func configuredBlocklists(settings config.SecurityBlocklists) []blocklist.Source {
	sources := []blocklist.Source{blocklist.BuiltinSource()}
	for _, configured := range settings.ExtraSources {
		enabled := configured.Enabled == nil || *configured.Enabled
		sources = append(sources, blocklist.Source{
			ID: configured.ID, Type: configured.Type, URL: configured.URL,
			Format: configured.Format, Enabled: enabled,
		})
	}
	return sources
}

func (s *Server) refreshBlocklists(ctx context.Context, force bool) error {
	if s.Blocklists == nil {
		return nil
	}
	settings := s.Config.Server.Security.Blocklists
	if !settings.Enabled {
		return nil
	}
	s.blocklistMu.RLock()
	sources := append([]blocklist.Source(nil), s.blocklistSources...)
	s.blocklistMu.RUnlock()
	var errs []error
	for _, source := range sources {
		if !source.Enabled {
			continue
		}
		status, err := s.Blocklists.Update(ctx, source, force)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s", source.ID, status.LastError))
		}
	}
	health.RefreshRegistered()
	s.refreshHealthSnapshot(ctx)
	return errors.Join(errs...)
}

func (s *Server) trustedProxyPrefixes() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, value := range s.Config.Server.TrustedProxies.Additional {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		address, err := netip.ParseAddr(value)
		if err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	return prefixes
}
