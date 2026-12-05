package startup

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/webappsgo/redxt/src/dns"
)

// startDNS binds the core Do53 UDP/TCP service after the users database is
// ready, so authoritative answers read the same org-owned records as the API.
func (s *Server) startDNS() error {
	if !s.Config.DNS.Enabled {
		s.Log.Warnf("Core DNS listener is disabled")
		s.closeDNSPrebound()
		return nil
	}
	if s.UsersDB == nil {
		s.closeDNSPrebound()
		return nil
	}

	authoritative := dns.NewAuthoritative(s.UsersDB)
	var service *dns.Service
	var err error
	if s.privilegedListeners.dnsUDP != nil || s.privilegedListeners.dnsTCP != nil {
		service, err = dns.StartDo53WithListeners(s.privilegedListeners.dnsUDP, s.privilegedListeners.dnsTCP, authoritative.Handler())
	} else {
		service, err = dns.StartDo53(s.Config.DNSAddress(), s.Config.DNS.Port, authoritative.Handler())
	}
	if err != nil {
		return err
	}
	s.privilegedListeners.dnsUDP = nil
	s.privilegedListeners.dnsTCP = nil
	s.DNS = service
	s.DNSQuery = authoritative
	address := net.JoinHostPort(s.Config.DNSAddress(), strconv.Itoa(s.Config.DNS.Port))
	s.Log.Infof("Do53 UDP and TCP listeners bound on %s", address)
	return nil
}

// startDoT starts the encrypted DNS transport after HTTP has prepared the
// shared certificate manager and listener that may answer ACME challenges.
func (s *Server) startDoT() error {
	if !s.Config.DNS.Enabled || !s.Config.DNS.DoT.Enabled || s.DNSQuery == nil {
		if s.privilegedListeners.dot != nil {
			_ = s.privilegedListeners.dot.Close()
			s.privilegedListeners.dot = nil
		}
		return nil
	}
	if s.SSL == nil {
		s.Log.Warnf("DoT listener is disabled because no TLS certificate is available")
		if s.privilegedListeners.dot != nil {
			_ = s.privilegedListeners.dot.Close()
			s.privilegedListeners.dot = nil
		}
		return nil
	}
	var service *dns.DoTService
	var err error
	if s.privilegedListeners.dot != nil {
		service, err = dns.StartDoTWithListener(s.privilegedListeners.dot, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	} else {
		service, err = dns.StartDoT(s.Config.DoTAddress(), s.Config.DNS.DoT.Port, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	}
	if err != nil {
		return err
	}
	s.privilegedListeners.dot = nil
	s.DoT = service
	address := net.JoinHostPort(s.Config.DoTAddress(), strconv.Itoa(s.Config.DNS.DoT.Port))
	s.Log.Infof("DoT TLS listener bound on %s", address)
	return nil
}

// startDoQ starts the encrypted DNS-over-QUIC transport after the shared
// certificate manager is ready.
func (s *Server) startDoQ() error {
	if !s.Config.DNS.Enabled || !s.Config.DNS.DoQ.Enabled || s.DNSQuery == nil {
		if s.privilegedListeners.doq != nil {
			_ = s.privilegedListeners.doq.Close()
			s.privilegedListeners.doq = nil
		}
		return nil
	}
	if s.SSL == nil {
		s.Log.Warnf("DoQ listener is disabled because no TLS certificate is available")
		if s.privilegedListeners.doq != nil {
			_ = s.privilegedListeners.doq.Close()
			s.privilegedListeners.doq = nil
		}
		return nil
	}
	var service *dns.DoQService
	var err error
	if s.privilegedListeners.doq != nil {
		service, err = dns.StartDoQWithPacketConn(s.privilegedListeners.doq, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	} else {
		service, err = dns.StartDoQ(s.Config.DoQAddress(), s.Config.DNS.DoQ.Port, s.DNSQuery.Handler(), s.SSL.TLSConfig())
	}
	if err != nil {
		return err
	}
	s.privilegedListeners.doq = nil
	s.DoQ = service
	address := net.JoinHostPort(s.Config.DoQAddress(), strconv.Itoa(s.Config.DNS.DoQ.Port))
	s.Log.Infof("DoQ QUIC listener bound on %s", address)
	return nil
}

func (s *Server) closeDNSPrebound() {
	for _, listener := range []interface{ Close() error }{
		s.privilegedListeners.dnsUDP,
		s.privilegedListeners.dnsTCP,
		s.privilegedListeners.dot,
		s.privilegedListeners.doq,
	} {
		if listener != nil {
			_ = listener.Close()
		}
	}
	s.privilegedListeners.dnsUDP = nil
	s.privilegedListeners.dnsTCP = nil
	s.privilegedListeners.dot = nil
	s.privilegedListeners.doq = nil
}

// stopDNS closes DNS transports before the database they serve closes.
func (s *Server) stopDNS() error {
	var errs []error
	if s.DoT != nil {
		if err := s.DoT.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DoT listener: %w", err))
		}
		s.DoT = nil
	}
	if s.DoQ != nil {
		if err := s.DoQ.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DoQ listener: %w", err))
		}
		s.DoQ = nil
	}
	if s.DNS != nil {
		if err := s.DNS.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DNS listeners: %w", err))
		}
		s.DNS = nil
	}
	return errors.Join(errs...)
}
