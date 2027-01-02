package startup

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	dnstapwire "github.com/dnstap/golang-dnstap"
	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	dnstapservice "github.com/webappsgo/redxt/src/dnstap"
)

func (s *Server) configureDNSDnstap(authoritative *dnsservice.Authoritative, settings config.DNSDnstap) error {
	if authoritative == nil {
		return nil
	}
	var next *dnstapservice.Exporter
	if settings.Enabled {
		socket, err := config.ValidateDNSDnstapSocket(settings.Socket)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(s.Paths.Logs) {
			return fmt.Errorf("DNS dnstap requires an absolute log directory")
		}
		identity := strings.TrimSpace(s.Config.Server.Cluster.NodeID)
		if identity == "" {
			identity = strings.TrimSpace(s.Config.Server.FQDN)
		}
		next, err = dnstapservice.NewExporter(filepath.Join(s.Paths.Logs, socket), dnstapservice.Options{
			Identity: identity,
			Version:  version.Version(),
			OnFailure: func() {
				s.logDNSDnstapFailure()
			},
		})
		if err != nil {
			return err
		}
		next.Start()
	}

	s.dnstapMu.Lock()
	previous := s.dnstapExporter
	s.dnstapExporter = next
	if next == nil {
		authoritative.SetDnstapObserver(nil)
	} else {
		authoritative.SetDnstapObserver(func(request, response *mdns.Msg, remote, local net.Addr, protocol dnstapwire.SocketProtocol, latency time.Duration) {
			next.Observe(request, response, remote, local, protocol, latency)
		})
	}
	s.dnstapMu.Unlock()
	if previous != nil {
		_ = previous.Close()
	}
	return nil
}

func (s *Server) applyDNSDnstapSettings(settings config.DNSDnstap) {
	if s == nil || s.DNSQuery == nil {
		return
	}
	if err := s.configureDNSDnstap(s.DNSQuery, settings); err != nil && s.Log != nil {
		s.Log.Warnf("DNS dnstap settings could not be applied")
	}
}

func (s *Server) stopDNSDnstap() error {
	s.dnstapMu.Lock()
	if s.DNSQuery != nil {
		s.DNSQuery.SetDnstapObserver(nil)
	}
	exporter := s.dnstapExporter
	s.dnstapExporter = nil
	s.dnstapMu.Unlock()
	if exporter == nil {
		return nil
	}
	return exporter.Close()
}

func (s *Server) logDNSDnstapFailure() {
	if s == nil || s.Log == nil {
		return
	}
	now := time.Now().UnixNano()
	previous := s.dnstapWarnAt.Load()
	if previous != 0 && now-previous < int64(time.Minute) || !s.dnstapWarnAt.CompareAndSwap(previous, now) {
		return
	}
	s.dnstapMu.Lock()
	dropped := uint64(0)
	if s.dnstapExporter != nil {
		dropped = s.dnstapExporter.Dropped()
	}
	s.dnstapMu.Unlock()
	s.Log.Warnf("DNS dnstap delivery failed; dropped events=%d", dropped)
}
