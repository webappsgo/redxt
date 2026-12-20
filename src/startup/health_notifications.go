package startup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/database"
)

var databaseCredentialPattern = regexp.MustCompile(`(?i)(password|passwd|pwd|token|secret)=([^&\s]+)`)
var databaseURLCredentialPattern = regexp.MustCompile(`://[^/@\s]+@`)

func (s *Server) runDatabaseCheck(ctx context.Context) error {
	if !s.Config.Server.Notifications.DatabaseError.Enabled {
		return nil
	}
	err := s.databaseProbeError(ctx)
	now := time.Now().UTC()
	s.healthNotificationMu.Lock()
	defer s.healthNotificationMu.Unlock()
	settings := s.Config.Server.Notifications.DatabaseError
	if err == nil {
		if s.databaseFailureCount > 0 {
			if s.Log != nil {
				s.Log.Infof("Database connection recovered")
			}
			s.databaseFailureCount = 0
			s.databaseFailureSince = time.Time{}
			s.databaseLastAlert = time.Time{}
		}
		return nil
	}
	if s.databaseFailureCount == 0 {
		s.databaseFailureSince = now
	}
	s.databaseFailureCount++
	failures := settings.Failures
	if failures < 1 {
		failures = 3
	}
	repeat := settings.Repeat.Duration()
	if repeat <= 0 {
		repeat = 24 * time.Hour
	}
	if s.databaseFailureCount >= failures && (s.databaseLastAlert.IsZero() || now.Sub(s.databaseLastAlert) >= repeat) {
		if s.Log != nil {
			s.Log.Warnf("Database connection problem since %s: %s", s.databaseFailureSince.Format(time.RFC3339), redactDatabaseError(err.Error(), s.Config.Server.Database.User, s.Config.Server.Database.Password, s.Config.Server.Database.Token, s.Config.Server.Database.URL))
		}
		if s.adminNotifier != nil {
			s.adminNotifier.NotifyDatabaseFailure(ctx, s.databaseFailureSince, redactDatabaseError(err.Error(), s.Config.Server.Database.User, s.Config.Server.Database.Password, s.Config.Server.Database.Token, s.Config.Server.Database.URL))
		}
		s.databaseLastAlert = now
	}
	return nil
}

func (s *Server) databaseProbeError(ctx context.Context) error {
	if s.ServerDB == nil || s.UsersDB == nil {
		return fmt.Errorf("database handles are unavailable")
	}
	for name, db := range map[string]*database.DB{"server": s.ServerDB, "users": s.UsersDB} {
		if db == nil {
			return fmt.Errorf("%s database handle is unavailable", name)
		}
		probeCtx, cancel := context.WithTimeout(ctx, databaseProbeTimeout)
		var value int
		err := db.QueryRowContext(probeCtx, "SELECT 1").Scan(&value)
		cancel()
		if err != nil {
			return fmt.Errorf("%s database probe failed: %w", name, err)
		}
		if value != 1 {
			return fmt.Errorf("%s database probe returned an unexpected result", name)
		}
	}
	return nil
}

func redactDatabaseError(message string, credentials ...string) string {
	for _, credential := range credentials {
		if credential != "" {
			message = strings.ReplaceAll(message, credential, "[redacted]")
		}
	}
	message = databaseCredentialPattern.ReplaceAllString(message, "$1=[redacted]")
	message = databaseURLCredentialPattern.ReplaceAllString(message, "://[redacted]@")
	return message
}

func (s *Server) runDiskCheck(ctx context.Context) error {
	settings := s.Config.Server.Notifications.DiskLow
	if !settings.Enabled {
		return nil
	}
	threshold := settings.ThresholdPercent
	if threshold < 1 || threshold > 100 {
		threshold = 85
	}
	repeat := settings.Repeat.Duration()
	if repeat <= 0 {
		repeat = 24 * time.Hour
	}
	paths := []string{s.Paths.Data, s.Paths.Logs, s.Paths.Backup}
	seen := make(map[string]struct{}, len(paths))
	now := time.Now().UTC()
	s.healthNotificationMu.Lock()
	defer s.healthNotificationMu.Unlock()
	if s.diskAlerts == nil {
		s.diskAlerts = make(map[string]time.Time)
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		volume, err := filesystemVolumeID(path)
		if err != nil {
			continue
		}
		if _, ok := seen[volume]; ok {
			continue
		}
		seen[volume] = struct{}{}
		total, free, err := backup.DiskUsage(path)
		if err != nil || total == 0 {
			continue
		}
		used := int((total - min(total, free)) * 100 / total)
		lastAlert, alerted := s.diskAlerts[volume]
		if used <= threshold-5 {
			if alerted {
				delete(s.diskAlerts, volume)
				if s.Log != nil {
					s.Log.Infof("Disk space recovered on %s", path)
				}
			}
			continue
		}
		if used < threshold || (alerted && now.Sub(lastAlert) < repeat) {
			continue
		}
		if s.Log != nil {
			s.Log.Warnf("Disk space low on %s: %d%% used", path, used)
		}
		if s.adminNotifier != nil {
			s.adminNotifier.NotifyDiskLow(ctx, path, used, free, threshold)
		}
		s.diskAlerts[volume] = now
	}
	return nil
}

func filesystemVolumeID(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	system := reflect.ValueOf(info.Sys())
	if system.IsValid() && system.Kind() == reflect.Pointer {
		system = system.Elem()
	}
	if !system.IsValid() || system.Kind() != reflect.Struct {
		return filepath.Clean(resolved), nil
	}
	for _, fieldName := range []string{"Dev", "VolumeSerialNumber"} {
		field := system.FieldByName(fieldName)
		if field.IsValid() && field.CanUint() {
			return fmt.Sprintf("%s:%d", fieldName, field.Uint()), nil
		}
	}
	volume := filepath.VolumeName(resolved)
	if volume != "" {
		return strings.ToLower(volume), nil
	}
	return filepath.Clean(resolved), nil
}
