package middleware

import (
	"net/http"
	"sync"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
)

// TransferLimiter bounds concurrent upload, download, and stream requests
// across the route handlers that share this limiter.
type TransferLimiter struct {
	mu     sync.Mutex
	active map[string]int
}

// NewTransferLimiter creates an empty process-local transfer limiter.
func NewTransferLimiter() *TransferLimiter {
	return &TransferLimiter{active: make(map[string]int)}
}

// Wrap enforces the configured per-client cap for a transfer-class route.
func (l *TransferLimiter) Wrap(class string, limit func() int, clientIP func(*http.Request) string, next http.Handler) http.Handler {
	if class != "upload" && class != "download" && class != "stream" {
		return next
	}
	if l == nil {
		l = NewTransferLimiter()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		maximum := config.DefaultTransfersPerClient
		if limit != nil {
			if configured := limit(); configured > 0 {
				maximum = configured
			}
		}
		key := transferClientKey(r, clientIP)
		l.mu.Lock()
		if l.active[key] >= maximum {
			l.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			_ = apierror.SendErrorCode(w, apierror.CodeRateLimited)
			return
		}
		l.active[key]++
		l.mu.Unlock()
		defer func() {
			l.mu.Lock()
			l.active[key]--
			if l.active[key] == 0 {
				delete(l.active, key)
			}
			l.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func transferClientKey(r *http.Request, clientIP func(*http.Request) string) string {
	if info, ok := AuthFromContext(r.Context()); ok && info.Subject != "" {
		return "subject:" + info.Kind + ":" + info.Subject
	}
	address := "unknown"
	if clientIP != nil {
		if value := clientIP(r); value != "" {
			address = value
		}
	} else if value := remoteHost(r); value != "" {
		address = value
	}
	return "ip:" + address
}
