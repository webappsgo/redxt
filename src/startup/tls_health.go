package startup

import (
	"time"

	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/ssl"
)

const tlsCertificateHealthKey = "certificate_tls"

func tlsCertificateStatus(cert *ssl.Certificate, now time.Time) string {
	if cert == nil || !now.Before(cert.NotAfter) {
		return health.CheckError
	}
	if !now.Before(cert.NotAfter.Add(-30 * 24 * time.Hour)) {
		return health.CheckDegraded
	}
	return health.CheckOK
}

func registerTLSCertificateHealth(manager *ssl.Manager, warnf func(string, ...any)) {
	err := health.Register(tlsCertificateHealthKey, false, func() string {
		if manager == nil {
			return health.CheckError
		}
		return tlsCertificateStatus(manager.Current(), time.Now().UTC())
	})
	if err != nil && warnf != nil {
		warnf("Registering TLS certificate health check: %v", err)
	}
}
