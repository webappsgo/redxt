package middleware

import (
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

// FileUploadRateLimitOptions supplies the authenticated multipart upload budget.
type FileUploadRateLimitOptions struct {
	CurrentLimit func() config.LimitBucket
	Store        RateLimitStore
	Fallback     *MemoryStore
	ClientIP     func(*http.Request) string
	OnError      func(*http.Request, error)
	OnFallback   func(bool)
	Now          func() time.Time
}

// FileUploadRateLimit limits multipart requests per principal and client IP.
func FileUploadRateLimit(opts FileUploadRateLimitOptions) Middleware {
	store := opts.Store
	if store == nil {
		store = NewMemoryStore()
	}
	fallback := opts.Fallback
	if fallback == nil {
		fallback = NewMemoryStore()
	}
	clientIP := opts.ClientIP
	if clientIP == nil {
		clientIP = remoteHost
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	var fallbackActive atomic.Bool

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMultipartRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			bucket := config.LimitBucket{Requests: 10, Window: 3600}
			if opts.CurrentLimit != nil {
				bucket = opts.CurrentLimit()
			}
			if bucket.Requests < 1 || bucket.Window < 1 {
				bucket = config.LimitBucket{Requests: 10, Window: 3600}
			}
			ip := clientIP(r)
			identifier := ip
			if auth, ok := AuthFromContext(r.Context()); ok && auth.Subject != "" && auth.Kind != "" {
				identifier = fmt.Sprintf("%s|%s:%s", ip, auth.Kind, auth.Subject)
			}
			window := time.Duration(bucket.Window) * time.Second
			at := now()
			decision, err := store.Allow(identifier, BucketFileUpload, bucket.Requests, window, at)
			if err != nil {
				if !fallbackActive.Swap(true) {
					if opts.OnError != nil {
						opts.OnError(r, err)
					}
					if opts.OnFallback != nil {
						opts.OnFallback(true)
					}
				}
				decision, _ = fallback.Allow(identifier, BucketFileUpload, bucket.Requests, window, at)
			} else {
				if fallbackActive.Swap(false) && opts.OnFallback != nil {
					opts.OnFallback(false)
				}
				if store != fallback && decision.Allowed {
					_, _ = fallback.Allow(identifier, BucketFileUpload, bucket.Requests, window, at)
				}
			}
			if !decision.Allowed {
				writeRateLimited(w, decision)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isMultipartRequest(r *http.Request) bool {
	if r == nil || (r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch) {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && strings.EqualFold(mediaType, "multipart/form-data")
}
