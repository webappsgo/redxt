package startup

import (
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/notify"
)

const smtpHealthCheckKey = "smtp_delivery"

func registerSMTPHealth(cfg *config.Config, test smtpConnectionTester, warnf func(string, ...any)) {
	if cfg == nil {
		health.Unregister(smtpHealthCheckKey)
		return
	}
	host, port, available := cfg.SMTPRuntime()
	if !available || host == "" {
		health.Unregister(smtpHealthCheckKey)
		return
	}
	if test == nil {
		test = notify.TestConnection
	}
	err := health.Register(smtpHealthCheckKey, false, func() string {
		if test(host, port, 2*time.Second) != nil {
			return health.CheckError
		}
		return health.CheckOK
	})
	if err != nil && warnf != nil {
		warnf("Registering SMTP delivery health check: %v", err)
	}
}
