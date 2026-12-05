package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/logging"
)

func TestLoggingRedactsOneShotVerificationTokensFromPath(t *testing.T) {
	var entry logging.Entry
	handler := Logging(LoggingOptions{Sink: func(got logging.Entry) { entry = got }})
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/secret-verification-token", nil)
	handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), request)
	if entry.Path != "/server/auth/verify/[redacted]" {
		t.Fatalf("logged path = %q, want one-shot token redacted", entry.Path)
	}
}
