package startup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

const dhcpLeaseSeconds = 3600

func (s *Server) startDHCP(ctx context.Context) error {
	s.registerDHCPHealthChecks()
	if s.UsersDB == nil || s.ServerDB == nil {
		s.closeDHCPPrebound()
		return nil
	}
	if !s.Config.DHCPv4.Enabled {
		s.closeDHCPv4Prebound()
	} else if s.DHCPv4 == nil {
		if err := s.startDHCPv4(ctx); err != nil {
			s.closeDHCPv4Prebound()
			s.dhcpv4HealthReady.Store(false)
			s.warnDHCPListenerUnavailable("DHCPv4", err)
		}
	}
	if !s.Config.DHCPv6.Enabled {
		s.closeDHCPv6Prebound()
	} else if s.DHCPv6 == nil {
		if err := s.startDHCPv6(ctx); err != nil {
			s.closeDHCPv6Prebound()
			s.dhcpv6HealthReady.Store(false)
			s.warnDHCPListenerUnavailable("DHCPv6", err)
		}
	}
	return nil
}

func (s *Server) startDHCPv4(ctx context.Context) error {
	listener := s.privilegedListeners.dhcpv4
	var err error
	if listener == nil {
		listener, err = net.ListenPacket("udp", net.JoinHostPort(s.Config.DHCPv4Address(), strconv.Itoa(s.Config.DHCPv4.Port)))
		if err != nil {
			return fmt.Errorf("startup: bind DHCPv4 listener: %w", err)
		}
	}
	nodeID, err := s.nodeIdentityID(ctx)
	if err != nil {
		_ = listener.Close()
		return err
	}
	serverID := configuredDHCPServerAddress(s.Config.DHCPv4.AdvertiseAddress, "ipv4")
	resolver := newOrgDHCPv4ScopeResolver(s.ServerDB, s.UsersDB, nodeID, serverID, dhcpLeaseSeconds)
	policy, err := service.New(service.Options{
		Store: store.New(s.UsersDB), ServerDB: s.ServerDB, Config: s.Config,
		BuildURL: s.pxePublicURL,
	})
	if err != nil {
		_ = listener.Close()
		return err
	}
	running, err := dhcpv4.Start(ctx, listener, &dhcpv4.Server{
		Handler: loggedDHCPv4Handler(s.Log, policy.OrgDHCPv4PacketHandler(resolver)),
		OnError: func(error) {
			s.Log.Protocol("dhcp", "errors", slog.LevelError, "DHCPv4 packet processing failed")
		},
	})
	if err != nil {
		_ = listener.Close()
		return err
	}
	s.privilegedListeners.dhcpv4 = nil
	s.DHCPv4 = running
	s.dhcpv4HealthReady.Store(true)
	return nil
}

func (s *Server) startDHCPv6(ctx context.Context) error {
	listener := s.privilegedListeners.dhcpv6
	var err error
	if listener == nil {
		listener, err = net.ListenPacket("udp", net.JoinHostPort(s.Config.DHCPv6Address(), strconv.Itoa(s.Config.DHCPv6.Port)))
		if err != nil {
			return fmt.Errorf("startup: bind DHCPv6 listener: %w", err)
		}
	}
	nodeID, err := s.nodeIdentityID(ctx)
	if err != nil {
		_ = listener.Close()
		return err
	}
	serverDUID, err := configuredDHCPServerDUID(s.Config.DHCPv6.ServerDUID, nodeID)
	if err != nil {
		_ = listener.Close()
		return err
	}
	if s.Config.DHCPv6.ServerDUID == "" {
		s.Config.DHCPv6.ServerDUID = hex.EncodeToString(serverDUID)
		if err := s.Config.Save(); err != nil {
			_ = listener.Close()
			return fmt.Errorf("startup: persist DHCPv6 server DUID: %w", err)
		}
	}
	serverAddress := configuredDHCPServerAddress(s.Config.DHCPv6.AdvertiseAddress, "ipv6")
	resolver := newOrgDHCPv6ScopeResolverWithServerAddress(s.ServerDB, s.UsersDB, nodeID,
		serverDUID, serverAddress, dhcpLeaseSeconds)
	policy, err := service.New(service.Options{
		Store: store.New(s.UsersDB), ServerDB: s.ServerDB, Config: s.Config,
		BuildURL: s.pxePublicURL,
	})
	if err != nil {
		_ = listener.Close()
		return err
	}
	running, err := dhcpv6.Start(ctx, listener, &dhcpv6.Server{
		Handler: loggedDHCPv6Handler(s.Log, policy.OrgDHCPv6PacketHandler(resolver)),
		OnError: func(error) {
			s.Log.Protocol("dhcp", "errors", slog.LevelError, "DHCPv6 packet processing failed")
		},
	})
	if err != nil {
		_ = listener.Close()
		return err
	}
	s.privilegedListeners.dhcpv6 = nil
	s.DHCPv6 = running
	s.dhcpv6HealthReady.Store(true)
	return nil
}

func loggedDHCPv4Handler(logger interface {
	Protocol(string, string, slog.Level, string, ...slog.Attr)
}, handler dhcpv4.PacketHandler) dhcpv4.PacketHandler {
	return func(ctx context.Context, request dhcpv4.Request) (*dhcpv4.Packet, error) {
		requestType, _ := request.Packet.MessageType()
		response, err := handler(ctx, request)
		attrs := []slog.Attr{slog.String("family", "ipv4"), slog.Int("request_type", int(requestType))}
		if err != nil {
			return nil, err
		}
		if response == nil {
			logger.Protocol("dhcp", "errors", slog.LevelWarn, "DHCPv4 request was dropped", attrs...)
			return nil, nil
		}
		responseType, _ := response.MessageType()
		attrs = append(attrs, slog.Int("response_type", int(responseType)))
		logger.Protocol("dhcp", "transactions", slog.LevelInfo, "DHCPv4 request completed", attrs...)
		return response, nil
	}
}

func loggedDHCPv6Handler(logger interface {
	Protocol(string, string, slog.Level, string, ...slog.Attr)
}, handler dhcpv6.PacketHandler) dhcpv6.PacketHandler {
	return func(ctx context.Context, request dhcpv6.Request) (*dhcpv6.Packet, error) {
		attrs := []slog.Attr{slog.String("family", "ipv6"), slog.Int("request_type", int(request.Packet.MessageType))}
		response, err := handler(ctx, request)
		if err != nil {
			return nil, err
		}
		if response == nil {
			logger.Protocol("dhcp", "errors", slog.LevelWarn, "DHCPv6 request was dropped", attrs...)
			return nil, nil
		}
		attrs = append(attrs, slog.Int("response_type", int(response.MessageType)))
		logger.Protocol("dhcp", "transactions", slog.LevelInfo, "DHCPv6 request completed", attrs...)
		return response, nil
	}
}

func (s *Server) warnDHCPListenerUnavailable(family string, err error) {
	if s.Log != nil {
		s.Log.Warnf("%s listener is unavailable for this run: %v", family, err)
	}
}

func (s *Server) pxePublicURL(path string) string {
	if s.URLVars == nil {
		return ""
	}
	baseURL := strings.TrimSuffix(s.URLVars.BaseURLPrefix(nil), "/")
	return s.URLVars.BuildURL(nil, baseURL+path)
}

func configuredDHCPServerDUID(configured, nodeID string) ([]byte, error) {
	if configured == "" {
		return dhcpServerDUID(nodeID), nil
	}
	duid, err := hex.DecodeString(configured)
	if err != nil || len(duid) < 3 || len(duid) > 128 {
		return nil, errors.New("startup: configured DHCPv6 server DUID is invalid")
	}
	return duid, nil
}

func dhcpServerDUID(nodeID string) []byte {
	digest := sha256.Sum256([]byte("redxt-dhcpv6-duid:" + nodeID))
	duid := make([]byte, 18)
	duid[0], duid[1] = 0, 4
	copy(duid[2:], digest[:16])
	duid[8] = (duid[8] & 0x0f) | 0x50
	duid[10] = (duid[10] & 0x3f) | 0x80
	return duid
}

func configuredDHCPServerAddress(raw, family string) netip.Addr {
	address, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || address.String() != strings.TrimSpace(raw) || !address.IsGlobalUnicast() ||
		address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() || address.IsMulticast() ||
		family == "ipv4" && !address.Is4() || family == "ipv6" && (!address.Is6() || address.Is4In6()) {
		return netip.Addr{}
	}
	return address
}

func (s *Server) closeDHCPv4Prebound() {
	if s.privilegedListeners.dhcpv4 != nil {
		_ = s.privilegedListeners.dhcpv4.Close()
		s.privilegedListeners.dhcpv4 = nil
	}
}

func (s *Server) closeDHCPv6Prebound() {
	if s.privilegedListeners.dhcpv6 != nil {
		_ = s.privilegedListeners.dhcpv6.Close()
		s.privilegedListeners.dhcpv6 = nil
	}
}

func (s *Server) closeDHCPPrebound() {
	s.closeDHCPv4Prebound()
	s.closeDHCPv6Prebound()
}

func (s *Server) stopDHCP() error {
	s.dhcpv4HealthReady.Store(false)
	s.dhcpv6HealthReady.Store(false)
	var errs []error
	if s.DHCPv4 != nil {
		if err := s.DHCPv4.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DHCPv4 listener: %w", err))
		}
		s.DHCPv4 = nil
	}
	if s.DHCPv6 != nil {
		if err := s.DHCPv6.Shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("stopping DHCPv6 listener: %w", err))
		}
		s.DHCPv6 = nil
	}
	s.closeDHCPPrebound()
	return errors.Join(errs...)
}
