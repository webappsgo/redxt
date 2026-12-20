package middleware

import (
	"net/http"
	"sync/atomic"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
)

// ActiveRequestLimit rejects work immediately when the configured number of
// executing handlers is already active. It does not queue requests.
func ActiveRequestLimit(configured func() int) Middleware {
	var active atomic.Int64
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit := 0
			if configured != nil {
				limit = configured()
			}
			if limit < 1 {
				limit = config.DefaultMaxActiveRequests()
			}
			for {
				current := active.Load()
				if current >= int64(limit) {
					w.Header().Set("Retry-After", "1")
					_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
					return
				}
				if active.CompareAndSwap(current, current+1) {
					break
				}
			}
			defer active.Add(-1)
			next.ServeHTTP(w, r)
		})
	}
}
