package startup

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

const (
	clusterConfigPollInterval = 5 * time.Second
	clusterConfigSyncInterval = 5 * time.Minute
)

func clusterConfigValues(snapshot database.ClusterConfigSnapshot) map[string]string {
	values := make(map[string]string, len(snapshot.Entries))
	for _, entry := range snapshot.Entries {
		if strings.HasPrefix(entry.Key, "assets.") {
			continue
		}
		values[entry.Key] = entry.Value
	}
	return values
}

func (s *Server) startClusterConfigSync(ctx context.Context) {
	if s.configSyncCancel != nil || s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres {
		return
	}
	watchCtx, cancel := context.WithCancel(ctx)
	s.configSyncCancel = cancel
	s.configSyncWG.Add(1)
	go s.runClusterConfigSync(watchCtx)
}

func (s *Server) runClusterConfigSync(ctx context.Context) {
	defer s.configSyncWG.Done()
	poll := time.NewTicker(clusterConfigPollInterval)
	defer poll.Stop()
	reconcile := time.NewTicker(clusterConfigSyncInterval)
	defer reconcile.Stop()
	bootAssets := time.NewTicker(clusterBootAssetSyncInterval)
	defer bootAssets.Stop()

	snapshot, err := database.ReadClusterConfig(ctx, s.ServerDB)
	lastVersion := int64(-1)
	if err == nil {
		lastVersion = snapshot.Version
	}
	degraded := err != nil
	if degraded {
		s.Log.Warnf("Cluster configuration sync is temporarily unavailable")
	}
	fileDegraded := false
	assetDegraded := false
	bootAssetsDegraded := false
	secretDegraded := false
	syncSecrets := func() {
		if err := s.syncClusterSecretSnapshot(ctx); err != nil {
			if !secretDegraded && s.Log != nil {
				s.Log.Warnf("Cluster secret sync is temporarily unavailable")
			}
			secretDegraded = true
			return
		}
		if secretDegraded && s.Log != nil {
			s.Log.Infof("Cluster secret sync recovered")
		}
		secretDegraded = false
	}
	reconcileFile := func(snapshot database.ClusterConfigSnapshot) bool {
		if err := s.applyClusterConfigSnapshot(snapshot); err != nil {
			if !fileDegraded {
				s.Log.Warnf("Cluster configuration file could not be reconciled")
				fileDegraded = true
			}
			return false
		}
		if fileDegraded {
			s.Log.Infof("Cluster configuration file reconciliation recovered")
			fileDegraded = false
		}
		return true
	}
	syncBootAssets := func() {
		err := s.syncClusterBootAssets(ctx)
		err = s.applyClusterBootAssetSyncResult(ctx, err, nil)
		if err != nil {
			if !bootAssetsDegraded && s.Log != nil {
				s.Log.Warnf("Cluster PXE assets are not available on this node")
			}
			bootAssetsDegraded = true
			return
		}
		if bootAssetsDegraded && s.Log != nil {
			s.Log.Infof("Cluster PXE asset synchronization recovered")
		}
		bootAssetsDegraded = false
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			syncSecrets()
			if err := s.syncClusterPGPSecrets(ctx); err != nil {
				s.Log.Warnf("Cluster PGP key sync is temporarily unavailable")
			}
			snapshot, err := database.ReadClusterConfig(ctx, s.ServerDB)
			if err != nil {
				if !degraded {
					s.Log.Warnf("Cluster configuration sync is temporarily unavailable")
					degraded = true
				}
				continue
			}
			if degraded {
				s.Log.Infof("Cluster configuration sync recovered")
				degraded = false
			}
			if snapshot.Version == lastVersion {
				if err := s.syncLocalClusterAssets(ctx, snapshot, s.clusterNodeID); err != nil {
					if !assetDegraded {
						s.Log.Warnf("Cluster branding asset sync is temporarily unavailable")
						assetDegraded = true
					}
				} else if assetDegraded {
					s.Log.Infof("Cluster branding asset sync recovered")
					assetDegraded = false
				}
				continue
			}
			if !reconcileFile(snapshot) {
				continue
			}
			lastVersion = snapshot.Version
		case <-reconcile.C:
			syncSecrets()
			if err := s.syncClusterPGPSecrets(ctx); err != nil {
				s.Log.Warnf("Cluster PGP key sync is temporarily unavailable")
			}
			snapshot, err := database.ReadClusterConfig(ctx, s.ServerDB)
			if err != nil {
				if !degraded {
					s.Log.Warnf("Cluster configuration sync is temporarily unavailable")
					degraded = true
				}
				continue
			}
			if degraded {
				s.Log.Infof("Cluster configuration sync recovered")
				degraded = false
			}
			if !reconcileFile(snapshot) {
				continue
			}
			lastVersion = snapshot.Version
		case <-bootAssets.C:
			syncBootAssets()
		}
	}
}

func (s *Server) applyClusterBootAssetSyncResult(ctx context.Context, syncErr error,
	startListener func(context.Context) error) error {
	if syncErr != nil {
		if ctx.Err() == nil && s.clusterBootAssetsRequired {
			return errors.Join(syncErr, s.markClusterBootAssetsUnavailable())
		}
		return syncErr
	}
	if s.clusterBootAssetsRequired {
		s.clusterBootAssetsReady.Store(true)
	}
	if s.Config == nil || !s.Config.TFTP.Enabled || s.TFTP != nil {
		return nil
	}
	if startListener == nil {
		startListener = s.startTFTP
	}
	if err := startListener(ctx); err != nil {
		s.clusterBootAssetsReady.Store(false)
		return err
	}
	return nil
}

func (s *Server) writeClusterConfigSnapshot(snapshot database.ClusterConfigSnapshot) error {
	s.clusterFileMu.Lock()
	defer s.clusterFileMu.Unlock()
	return s.writeClusterConfigSnapshotLocked(snapshot)
}

func (s *Server) writeClusterConfigSnapshotLocked(snapshot database.ClusterConfigSnapshot) error {
	if s.clusterFileSynced && snapshot.Version < s.clusterFileVersion {
		return nil
	}
	if err := config.WriteClusterSettings(s.Paths.Config, clusterConfigValues(snapshot)); err != nil {
		return err
	}
	s.clusterFileVersion = snapshot.Version
	s.clusterFileSynced = true
	return nil
}

func (s *Server) applyClusterConfigSnapshot(snapshot database.ClusterConfigSnapshot) error {
	s.configReloadMu.Lock()
	defer s.configReloadMu.Unlock()
	if err := s.writeClusterConfigSnapshot(snapshot); err != nil {
		return err
	}
	if err := s.applyClusterAssets(snapshot); err != nil {
		return err
	}
	loaded, err := config.Load(s.Paths)
	if err != nil {
		return err
	}
	oldLogs := s.Config.Server.Logs
	oldOutputColor := s.Config.Server.Output.Color
	oldLimits := s.Config.Server.Limits
	if s.HTTP != nil {
		reasons, err := loaded.PreserveRestartRequired(s.Config)
		if err != nil {
			return err
		}
		if len(reasons) > 0 {
			s.Log.Warnf("Configuration changes require a restart: %s", strings.Join(loaded.PendingRestartSettings(), ", "))
		}
		loaded.EnableRestartDeferral()
	}
	s.bindClusterConfigWriter(loaded, snapshot)
	s.Config.ReplaceFrom(loaded)
	newLimits := s.Config.Server.Limits
	if s.HTTP != nil && (oldLimits.ReadTimeout != newLimits.ReadTimeout || oldLimits.WriteTimeout != newLimits.WriteTimeout || oldLimits.IdleTimeout != newLimits.IdleTimeout) {
		if err := s.HTTP.ReloadTimeouts(); err != nil {
			s.Log.Warnf("Cluster configuration reloaded but HTTP timeout servers could not fully drain")
		}
	}
	if s.URLVars != nil {
		s.URLVars.SetURLSettings(s.Config.Server.PublicOrigin, s.Config.Server.URLDetection)
	}
	if s.HTTP != nil && (!reflect.DeepEqual(oldLogs, s.Config.Server.Logs) || oldOutputColor != s.Config.Server.Output.Color) {
		if err := s.reconfigureLoggerFromCurrentConfig(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) bindClusterConfigWriter(cfg *config.Config, snapshot database.ClusterConfigSnapshot) {
	cfg.SetClusterSecretWriter(s.publishClusterSecretValues)
	revisions := make(map[string]int64, len(snapshot.Entries))
	for _, entry := range snapshot.Entries {
		revisions[entry.Key] = entry.Revision
	}
	cfg.SetClusterConfigWriter(func(key, value, actor string, observed int64) (int64, error) {
		revision, err := database.WriteClusterConfig(context.Background(), s.ServerDB, key, value, actor, observed)
		if err != nil {
			return 0, err
		}
		if strings.HasPrefix(key, "server.logs.") || key == "server.output.color" {
			if err := s.reconfigureLoggerFromCurrentConfig(); err != nil {
				s.Log.Warnf("Log settings changed but the active logger could not be replaced")
			}
		}
		updated, err := database.ReadClusterConfig(context.Background(), s.ServerDB)
		if err != nil {
			s.Log.Warnf("Cluster configuration changed but its local file sync is pending")
			return revision, nil
		}
		if err := s.writeClusterConfigSnapshot(updated); err != nil {
			s.Log.Warnf("Cluster configuration changed but its local file sync is pending")
		}
		return revision, nil
	}, revisions)
}
