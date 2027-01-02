package startup

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/webappsgo/redxt/src/cve"
	"github.com/webappsgo/redxt/src/health"
)

// startCVE loads the last-good CVE data without making startup depend on NVD.
func (s *Server) startCVE(parent context.Context) {
	updater := &cve.Updater{Source: s.Config.Data.CVE.URL, Dir: filepath.Join(s.Paths.Security, "cve")}
	if s.Log != nil {
		updater.Warnf = s.Log.Warnf
	}
	s.CVE = updater
	if err := updater.Load(); err != nil && s.Log != nil {
		s.Log.Warnf("No valid NVD dataset is available yet: %v", err)
	}
	if err := health.Register("cve_nvd", false, func() string { return updater.HealthStatus(time.Now().UTC()) }); err != nil && s.Log != nil {
		s.Log.Warnf("Registering NVD health check: %v", err)
	}
	if s.Config.Data.Trivy.Enabled {
		trivy := &cve.TrivyUpdater{Source: s.Config.Data.Trivy.Source, Dir: filepath.Join(s.Paths.Security, "trivy")}
		s.Trivy = trivy
		if err := health.Register("trivy_db", false, func() string { return trivy.HealthStatus(time.Now().UTC()) }); err != nil && s.Log != nil {
			s.Log.Warnf("Registering Trivy health check: %v", err)
		}
	}
	if updater.HealthStatus(time.Now().UTC()) == health.CheckOK && (s.Trivy == nil || s.Trivy.HealthStatus(time.Now().UTC()) == health.CheckOK) {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	s.cveUpdateCancel = cancel
	s.cveUpdateWG.Add(1)
	go func() {
		defer s.cveUpdateWG.Done()
		if err := s.refreshCVE(ctx); err != nil && s.Log != nil {
			s.Log.Warnf("Initial vulnerability database update did not complete: %v", err)
		}
		s.refreshHealthSnapshot(ctx)
	}()
}

func (s *Server) refreshCVE(ctx context.Context) error {
	if s.CVE == nil {
		return nil
	}
	err := s.CVE.Update(ctx)
	if s.Trivy != nil {
		err = errors.Join(err, s.Trivy.Update(ctx))
	}
	s.refreshHealthSnapshot(ctx)
	return err
}
