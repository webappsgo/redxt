package startup

import (
	"context"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/notify"
)

func (s *Server) configureSMTP(ctx context.Context) {
	if s.Config == nil || ctx.Err() != nil {
		return
	}
	fqdn := ""
	if s.SSL != nil {
		fqdn = s.SSL.FQDN()
	}
	configureSMTP(ctx, s.Config, s.FirstRun, fqdn, s.Log, notify.Autodetect, notify.TestConnection)
}

type smtpAutodetector func(string, time.Duration) (notify.AutodetectResult, bool)
type smtpConnectionTester func(string, int, time.Duration) error

func configureSMTP(ctx context.Context, cfg *config.Config, firstRun bool, fqdn string, logger *logging.Logger, detect smtpAutodetector, test smtpConnectionTester) {
	if cfg == nil || ctx.Err() != nil {
		return
	}
	smtp := &cfg.Server.Notifications.Email.SMTP
	if smtp.Host != "" {
		if test == nil {
			test = notify.TestConnection
		}
		if err := test(smtp.Host, smtp.Port, 2*time.Second); err != nil && logger != nil {
			logger.Warnf("Configured SMTP connection test failed for %s:%d; email sending may be unavailable: %v", smtp.Host, smtp.Port, err)
		}
		return
	}
	if !firstRun {
		return
	}
	if detect == nil {
		detect = notify.Autodetect
	}
	result, found := detect(fqdn, 500*time.Millisecond)
	if !found {
		return
	}
	smtp.Host = result.Host
	smtp.Port = result.Port
	if err := cfg.Save(); err != nil && logger != nil {
		logger.Warnf("Detected SMTP server %s:%d but could not persist it: %v", result.Host, result.Port, err)
	}
	if logger != nil {
		logger.Infof("Detected SMTP server %s:%d (%s)", result.Host, result.Port, result.Source)
	}
}
