package admin

import (
	"net/http"

	"github.com/webappsgo/redxt/src/config"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func (h *Handler) routeHandler(class string, next http.Handler) http.Handler {
	limiter := h.transferLimiter
	if limiter == nil {
		limiter = middleware.NewTransferLimiter()
	}
	limited := limiter.Wrap(class, func() int { return config.DefaultTransfersPerClient }, h.clientIP, next)
	wrapped := middleware.RequestTimeout(class, func() middleware.RequestTimeoutPolicy {
		if h.config == nil {
			return middleware.RequestTimeoutPolicy{}
		}
		limits := h.config.Limit
		return middleware.RequestTimeoutPolicy{
			Read: limits.Timeout.Read.Duration(), Write: limits.Timeout.Write.Duration(), Stall: config.DefaultTransferStallTimeout, MaxBodySize: int64(limits.MaxBodySize),
		}
	}, limited)
	return redxtserver.WithRouteClass(class, wrapped)
}
