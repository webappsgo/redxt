package startup

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
)

func (s *Server) startTFTP(ctx context.Context) error {
	s.registerTFTPHealthCheck()
	if !s.Config.TFTP.Enabled {
		s.closeTFTPPrebound()
		return nil
	}
	if s.UsersDB == nil || s.ServerDB == nil {
		s.closeTFTPPrebound()
		return nil
	}
	if s.TFTP != nil {
		return nil
	}
	if s.clusterBootAssetsRequired && !s.clusterBootAssetsReady.Load() {
		return nil
	}
	assetDir := filepath.Join(s.Paths.Data, "tftp", "assets")
	if err := paths.EnsureDir(assetDir, paths.DirMode()); err != nil {
		return err
	}
	assets, err := tftpservice.OpenAssetRoot(assetDir)
	if err != nil {
		return err
	}
	policy, err := tftpservice.ParseSourcePolicy(s.Config.TFTP.AccessCIDRs)
	if err != nil {
		_ = assets.Close()
		return err
	}
	policy, err = s.effectiveTFTPPolicy(ctx, policy)
	if err != nil {
		_ = assets.Close()
		return err
	}
	listener := s.privilegedListeners.tftpUDP
	if listener == nil {
		address := net.JoinHostPort(s.Config.TFTPAddress(), strconv.Itoa(s.Config.TFTP.Port))
		listener, err = net.ListenPacket("udp", address)
		if err != nil {
			_ = assets.Close()
			return err
		}
	}
	catalog := pxeCatalogOpener{
		dataDir: s.Paths.Data, profiles: store.New(s.UsersDB), assets: admin.NewService(s.UsersDB, s.ServerDB),
	}
	service, err := tftpservice.Start(ctx, listener, &tftpservice.Server{
		Assets: assets, Catalog: catalog, Policy: policy,
		OnEvent: func(outcome string) {
			switch outcome {
			case "completed":
				s.Log.Protocol("tftp", "access", slog.LevelInfo, "TFTP read transfer completed")
			case "failed":
				s.Log.Protocol("tftp", "errors", slog.LevelWarn, "TFTP read transfer failed")
			case "rejected":
				s.Log.Protocol("tftp", "errors", slog.LevelWarn, "TFTP request was rejected")
			}
		},
	})
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		return err
	}
	s.privilegedListeners.tftpUDP = nil
	s.TFTP = service
	s.tftpHealthReady.Store(true)
	s.Log.Infof("Read-only TFTP listener bound on %s", net.JoinHostPort(s.Config.TFTPAddress(), strconv.Itoa(s.Config.TFTP.Port)))
	return nil
}

func (s *Server) closeTFTPPrebound() {
	if s.privilegedListeners.tftpUDP != nil {
		_ = s.privilegedListeners.tftpUDP.Close()
		s.privilegedListeners.tftpUDP = nil
	}
}

func (s *Server) effectiveTFTPPolicy(ctx context.Context, base tftpservice.SourcePolicy) (tftpservice.SourcePolicy, error) {
	now := time.Now().UTC()
	addresses, err := activeAgentTFTPAddresses(ctx, s.ServerDB, s.UsersDB, now)
	if err != nil {
		return tftpservice.SourcePolicy{}, err
	}
	policy, err := tftpservice.WithExpiringAddresses(base, addresses)
	if err != nil {
		return tftpservice.SourcePolicy{}, err
	}
	networks, err := activeAgentTFTPClientNetworks(ctx, s.ServerDB, s.UsersDB, now)
	if err != nil {
		return tftpservice.SourcePolicy{}, err
	}
	return tftpservice.WithExpiringNetworks(policy, networks)
}

func (s *Server) stopTFTP() error {
	s.tftpHealthReady.Store(false)
	if s.TFTP == nil {
		s.closeTFTPPrebound()
		return nil
	}
	service := s.TFTP
	s.TFTP = nil
	if err := service.Shutdown(); err != nil {
		return errors.Join(errors.New("stopping TFTP listener"), err)
	}
	return nil
}

func (s *Server) markClusterBootAssetsUnavailable() error {
	s.clusterBootAssetsReady.Store(false)
	return s.stopTFTP()
}
