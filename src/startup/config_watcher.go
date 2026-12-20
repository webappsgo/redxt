package startup

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
)

const configFileWatchInterval = time.Second

func configFilesFingerprint(p paths.Paths) ([32]byte, error) {
	h := sha256.New()
	dropInDir, err := configDropInWatchPath(filepath.Dir(p.ConfigFile))
	if err != nil {
		return [32]byte{}, err
	}
	for _, root := range []string{
		p.ConfigFile,
		dropInDir,
		filepath.Join(filepath.Dir(p.ConfigFile), "secrets.yml"),
		filepath.Join(p.Data, "assets"),
	} {
		if err := fingerprintPath(h, root, root, true); err != nil {
			return [32]byte{}, err
		}
	}
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result, nil
}

func configDropInWatchPath(configDir string) (string, error) {
	serverDir := filepath.Join(configDir, "server.d")
	_, serverErr := os.Lstat(serverDir)
	if serverErr == nil {
		return serverDir, nil
	}
	if !os.IsNotExist(serverErr) {
		return "", fmt.Errorf("inspect configuration drop-in directory: %w", serverErr)
	}
	legacyDir := filepath.Join(configDir, "yaml.d")
	_, legacyErr := os.Lstat(legacyDir)
	if legacyErr == nil {
		return legacyDir, nil
	}
	if !os.IsNotExist(legacyErr) {
		return "", fmt.Errorf("inspect legacy configuration drop-in directory: %w", legacyErr)
	}
	return serverDir, nil
}

func fingerprintPath(h io.Writer, root, path string, followDirectoryLink bool) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		_, _ = io.WriteString(h, "missing\x00"+path+"\x00")
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect configuration watch path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return fmt.Errorf("read configuration watch symlink: %w", err)
		}
		_, _ = io.WriteString(h, target+"\x00")
		resolved, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect configuration watch target: %w", err)
		}
		if !resolved.IsDir() {
			return fingerprintContents(h, path)
		}
		if !followDirectoryLink {
			return nil
		}
		info = resolved
	}
	if info.IsDir() {
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", path, info.Mode())
	} else {
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00%d\x00%d\x00", path, info.Mode(), info.Size(), info.ModTime().UnixNano())
		return fingerprintContents(h, path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fmt.Errorf("read configuration watch directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		isDropInDir := filepath.Base(root) == "server.d" || filepath.Base(root) == "yaml.d"
		if entry.IsDir() && isDropInDir {
			continue
		}
		if isDropInDir &&
			(filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml" || strings.HasPrefix(name, ".")) {
			continue
		}
		child := filepath.Join(path, name)
		if err := fingerprintPath(h, root, child, false); err != nil {
			return err
		}
	}
	return nil
}

func fingerprintContents(h io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read configuration watch file: %w", err)
	}
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("hash configuration watch file: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close configuration watch file: %w", closeErr)
	}
	_, _ = io.WriteString(h, "\x00")
	return nil
}

func (s *Server) startConfigFileWatcher(ctx context.Context) {
	if s.configWatchCancel != nil || s.Config == nil {
		return
	}
	watchCtx, cancel := context.WithCancel(ctx)
	s.configWatchCancel = cancel
	s.configWatchWG.Add(1)
	go s.runConfigFileWatcher(watchCtx)
}

func (s *Server) runConfigFileWatcher(ctx context.Context) {
	defer s.configWatchWG.Done()
	last, err := configFilesFingerprint(s.Paths)
	if err != nil {
		s.Log.Warnf("Configuration file watcher could not inspect its initial paths")
		last = [32]byte{}
	}
	ticker := time.NewTicker(configFileWatchInterval)
	defer ticker.Stop()
	degraded := err != nil
	reloadDegraded := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			current, err := configFilesFingerprint(s.Paths)
			if err != nil {
				if !degraded {
					s.Log.Warnf("Configuration file watcher could not inspect its paths")
					degraded = true
				}
				continue
			}
			if degraded {
				s.Log.Infof("Configuration file watcher recovered")
				degraded = false
			}
			if current == last {
				continue
			}
			if err := s.reloadConfigFromFiles(); err != nil {
				if !reloadDegraded {
					s.Log.Warnf("Changed configuration files could not be reloaded; keeping the active configuration")
					reloadDegraded = true
				}
				continue
			}
			if reloadDegraded {
				s.Log.Infof("Configuration file reload recovered")
				reloadDegraded = false
			}
			last = current
		}
	}
}

func (s *Server) reloadConfigFromFiles() error {
	s.configReloadMu.Lock()
	defer s.configReloadMu.Unlock()
	loaded, err := config.Load(s.Paths)
	if err != nil {
		return err
	}
	for _, warning := range loaded.Warnings() {
		if strings.Contains(warning, "ignoring unparseable config") || strings.Contains(warning, "ignoring unparseable secrets file") || strings.Contains(warning, "ignoring unparseable config drop-in") {
			return fmt.Errorf("configuration parse failed")
		}
	}
	if loaded.SecretsUnavailable() {
		return fmt.Errorf("secrets file is unavailable")
	}
	applyCLIOverrides(loaded, s.cliOptions)
	s.earlySettings.Apply(loaded)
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
	if err := s.Config.PublishClusterSecretValuesFrom(loaded); err != nil {
		return fmt.Errorf("publish changed cluster secrets: %w", err)
	}
	if s.allowlistLookup != nil {
		allowlistEntries, err := loadAllowlistEntries(context.Background(), s.ServerDB, loaded.Server.Security.Allowlist)
		if err != nil {
			return fmt.Errorf("reload allowlist entries: %w", err)
		}
		if err := s.allowlistLookup.Load(allowlistEntries); err != nil {
			return fmt.Errorf("compile reloaded allowlist: %w", err)
		}
	}
	var reloadedTFTPPolicy *tftpservice.SourcePolicy
	if s.TFTP != nil && !reflect.DeepEqual(s.Config.TFTP.AccessCIDRs, loaded.TFTP.AccessCIDRs) {
		basePolicy, err := tftpservice.ParseSourcePolicy(loaded.TFTP.AccessCIDRs)
		if err != nil {
			return fmt.Errorf("reload TFTP access policy: %w", err)
		}
		policy, err := s.effectiveTFTPPolicy(context.Background(), basePolicy)
		if err != nil {
			return fmt.Errorf("reload effective TFTP access policy: %w", err)
		}
		reloadedTFTPPolicy = &policy
	}
	if err := s.reloadSchedulerConfiguration(context.Background(), s.Config.Server.Scheduler, loaded.Server.Scheduler); err != nil {
		return err
	}
	oldLogs := s.Config.Server.Logs
	oldOutputColor := s.Config.Server.Output.Color
	oldLimits := s.Config.Server.Limits
	s.Config.ReplaceFrom(loaded)
	if reloadedTFTPPolicy != nil {
		s.TFTP.SetPolicy(*reloadedTFTPPolicy)
	}
	newLimits := s.Config.Server.Limits
	if s.HTTP != nil && (oldLimits.ReadTimeout != newLimits.ReadTimeout || oldLimits.WriteTimeout != newLimits.WriteTimeout || oldLimits.IdleTimeout != newLimits.IdleTimeout) {
		if err := s.HTTP.ReloadTimeouts(); err != nil && s.Log != nil {
			s.Log.Warnf("Configuration reloaded but HTTP timeout servers could not fully drain")
		}
	}
	if s.URLVars != nil {
		s.URLVars.SetURLSettings(s.Config.Server.PublicOrigin, s.Config.Server.URLDetection)
	}
	if s.HTTP != nil && (!reflect.DeepEqual(oldLogs, s.Config.Server.Logs) || oldOutputColor != s.Config.Server.Output.Color) {
		if err := s.reconfigureLoggerFromCurrentConfig(); err != nil {
			if s.Log != nil {
				s.Log.Warnf("Configuration reloaded but the active logger could not be replaced")
			}
		}
	}
	for _, warning := range loaded.Warnings() {
		if s.Log != nil {
			s.Log.Warnf("%s", warning)
		}
	}
	return nil
}
