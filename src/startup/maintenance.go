package startup

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/security"
)

func (s *Server) enterDatabaseMaintenance() {
	now := time.Now().UTC()
	interval := s.Config.Server.Maintenance.SelfHealing.RetryInterval.Duration()
	next := now.Add(interval)
	s.maintenanceMu.Lock()
	s.maintenanceSince = now
	s.maintenanceAttempt = now
	s.maintenanceAttempts = 1
	s.maintenanceExhausted = false
	s.maintenanceNextAttempt = &next
	if maximum := s.Config.Server.Maintenance.SelfHealing.MaxAttempts; maximum > 0 && maximum <= 1 {
		s.maintenanceExhausted = true
		s.maintenanceNextAttempt = nil
	}
	s.maintenanceMu.Unlock()
	s.databaseMaintenance.Store(true)
}

func (s *Server) maintenanceHealth() *health.MaintenanceInfo {
	s.maintenanceMu.RLock()
	defer s.maintenanceMu.RUnlock()
	if s.clusterJoinMaintenance.Load() {
		return &health.MaintenanceInfo{
			Reason: "cluster_join", Message: "Waiting to join the configured cluster", Since: s.clusterJoinSince,
			SelfHealing: health.SelfHealingInfo{Enabled: true, Attempts: s.clusterJoinAttempts,
				LastAttempt: timePointer(s.clusterJoinAttempt), NextAttempt: timePointerValue(s.clusterJoinNextAttempt)},
		}
	}
	if !s.databaseMaintenance.Load() {
		return nil
	}
	return &health.MaintenanceInfo{
		Reason:  "database_connection",
		Message: "Database connection failed",
		Since:   s.maintenanceSince,
		SelfHealing: health.SelfHealingInfo{
			Enabled:     !s.maintenanceExhausted,
			Exhausted:   s.maintenanceExhausted,
			Attempts:    s.maintenanceAttempts,
			LastAttempt: timePointer(s.maintenanceAttempt),
			NextAttempt: timePointerValue(s.maintenanceNextAttempt),
		},
	}
}

func (s *Server) startDatabaseSelfHealing(parent context.Context) {
	if s.Config.Server.Maintenance.SelfHealing.MaxAttempts == 1 {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	s.maintenanceCancel = cancel
	s.maintenanceWG.Add(1)
	go func() {
		defer s.maintenanceWG.Done()
		interval := s.Config.Server.Maintenance.SelfHealing.RetryInterval.Duration()
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}

			if !s.recordDatabaseRetry() {
				return
			}
			if err := s.recoverDatabaseServices(ctx); err == nil {
				s.maintenanceMu.Lock()
				s.maintenanceNextAttempt = nil
				s.maintenanceMu.Unlock()
				s.refreshHealthSnapshotState(ctx, false)
				s.databaseMaintenance.Store(false)
				s.Log.Infof("Database connection recovered; exiting maintenance mode")
				return
			}

			s.maintenanceMu.Lock()
			maximum := s.Config.Server.Maintenance.SelfHealing.MaxAttempts
			if maximum > 0 && s.maintenanceAttempts >= maximum {
				s.maintenanceExhausted = true
				s.maintenanceNextAttempt = nil
			} else {
				next := time.Now().UTC().Add(interval)
				s.maintenanceNextAttempt = &next
			}
			exhausted := s.maintenanceExhausted
			s.maintenanceMu.Unlock()
			if exhausted {
				return
			}
			timer.Reset(interval)
		}
	}()
}

func (s *Server) recordDatabaseRetry() bool {
	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()
	maximum := s.Config.Server.Maintenance.SelfHealing.MaxAttempts
	if maximum > 0 && s.maintenanceAttempts >= maximum {
		s.maintenanceExhausted = true
		s.maintenanceNextAttempt = nil
		return false
	}
	now := time.Now().UTC()
	s.maintenanceAttempts++
	s.maintenanceAttempt = now
	next := now.Add(s.Config.Server.Maintenance.SelfHealing.RetryInterval.Duration())
	s.maintenanceNextAttempt = &next
	return true
}

func (s *Server) recoverDatabaseServices(ctx context.Context) error {
	serverDB, usersDB, err := openDatabaseHandles(ctx, s.Config, s.Paths.DB)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = serverDB.Close()
		_ = usersDB.Close()
		return err
	}

	var stopErrors []error
	if err := s.stopScheduler(); err != nil {
		stopErrors = append(stopErrors, err)
	}
	stopErrors = append(stopErrors, s.stopOverlays()...)
	if err := s.stopDNS(); err != nil {
		stopErrors = append(stopErrors, err)
	}
	if err := s.stopHTTP(); err != nil {
		stopErrors = append(stopErrors, err)
	}
	if err := errors.Join(stopErrors...); err != nil {
		_ = serverDB.Close()
		_ = usersDB.Close()
		return errors.Join(errors.New("stopping database-backed services for recovery"), err)
	}
	if s.ServerDB != nil {
		if err := s.ServerDB.Close(); err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return errors.Join(errors.New("closing previous server database for recovery"), err)
		}
	}
	if s.UsersDB != nil {
		if err := s.UsersDB.Close(); err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return errors.Join(errors.New("closing previous users database for recovery"), err)
		}
	}
	s.ServerDB, s.UsersDB = serverDB, usersDB
	s.SSL = nil

	if err := s.startDNS(); err != nil {
		s.Log.Warnf("Core DNS listener could not resume after database recovery: %v", err)
	}
	s.startBackup()
	if err := s.startHTTP(ctx); err != nil {
		return err
	}
	s.startOverlays(ctx)
	if err := s.startScheduler(ctx); err != nil {
		s.Log.Warnf("Scheduler could not resume after database recovery: %v", err)
	}
	if s.FirstRun {
		if token, err := s.ensureSetupToken(ctx); err == nil {
			s.SetupToken = token
		} else {
			s.Log.Warnf("First-run setup token could not be restored after database recovery: %v", err)
		}
	}
	return nil
}

func openDatabaseHandles(ctx context.Context, cfg *config.Config, dir string) (*database.DB, *database.DB, error) {
	serverDB, err := database.OpenServer(cfg.Server.Database, dir)
	if err != nil {
		return nil, nil, err
	}
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		_ = serverDB.Close()
		return nil, nil, err
	}
	if _, _, err := database.EnsureSecret(ctx, serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		_ = serverDB.Close()
		return nil, nil, err
	}
	usersDB, err := database.OpenUsers(cfg.Server.Database, dir)
	if err != nil {
		_ = serverDB.Close()
		return nil, nil, err
	}
	if err := database.EnsureUsersSchema(ctx, usersDB, legacyTOTPEncryptor(cfg)); err != nil {
		_ = serverDB.Close()
		_ = usersDB.Close()
		return nil, nil, err
	}
	return serverDB, usersDB, nil
}

func timePointer(value time.Time) *time.Time {
	copy := value
	return &copy
}

func timePointerValue(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	return timePointer(*value)
}
