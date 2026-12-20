package startup

import (
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/ssl"
)

func TestTLSCertificateStatus(t *testing.T) {
	now := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		cert *ssl.Certificate
		want string
	}{
		{name: "missing certificate", want: health.CheckError},
		{name: "expired certificate", cert: &ssl.Certificate{NotAfter: now}, want: health.CheckError},
		{name: "renewal window", cert: &ssl.Certificate{NotAfter: now.Add(30 * 24 * time.Hour)}, want: health.CheckDegraded},
		{name: "valid certificate", cert: &ssl.Certificate{NotAfter: now.Add(31 * 24 * time.Hour)}, want: health.CheckOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := tlsCertificateStatus(test.cert, now); got != test.want {
				t.Fatalf("tlsCertificateStatus() = %q, want %q", got, test.want)
			}
		})
	}
}
