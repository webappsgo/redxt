// Package formguard coalesces identical in-flight state-changing form posts.
package formguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
)

const (
	resultTTL           = 5 * time.Second
	defaultMaxBodyBytes = 10 << 20
)

type result struct {
	done      chan struct{}
	status    int
	header    http.Header
	body      []byte
	expiresAt time.Time
}

// Middleware waits for identical POSTs and returns the first request's
// response, without running the action more than once.
func Middleware(next http.Handler, sessionCookies []string, clientIP func(*http.Request) string, configuredBodyLimit ...int64) http.Handler {
	limit := int64(defaultMaxBodyBytes)
	if len(configuredBodyLimit) > 0 && configuredBodyLimit[0] > 0 {
		limit = configuredBodyLimit[0]
	}
	return MiddlewareWithBodyLimit(next, sessionCookies, clientIP, func() int64 { return limit })
}

// MiddlewareWithBodyLimit reads the current request-size cap for each form
// request so a live configuration reload applies without rebuilding the chain.
func MiddlewareWithBodyLimit(next http.Handler, sessionCookies []string, clientIP func(*http.Request) string, configuredBodyLimit func() int64) http.Handler {
	var mu sync.Mutex
	inFlight := make(map[string]*result)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil || !isURLFormContentType(r.Header.Get("Content-Type")) {
			next.ServeHTTP(w, r)
			return
		}
		maxBodyBytes := int64(defaultMaxBodyBytes)
		if configuredBodyLimit != nil {
			if configured := configuredBodyLimit(); configured > 0 {
				maxBodyBytes = configured
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		if r.ContentLength > maxBodyBytes {
			_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			} else {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			}
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		key := requestKey(r, sessionCookies, clientIP, body)
		now := time.Now()
		mu.Lock()
		for existingKey, existing := range inFlight {
			if !existing.expiresAt.IsZero() && !now.Before(existing.expiresAt) {
				delete(inFlight, existingKey)
			}
		}
		if existing := inFlight[key]; existing != nil {
			mu.Unlock()
			select {
			case <-existing.done:
				writeResult(w, existing)
			case <-r.Context().Done():
			}
			return
		}
		current := &result{done: make(chan struct{})}
		inFlight[key] = current
		mu.Unlock()

		capture := &responseCapture{header: make(http.Header)}
		next.ServeHTTP(capture, r)
		current.status = capture.status
		if current.status == 0 {
			current.status = http.StatusOK
		}
		current.header = capture.header.Clone()
		current.body = append([]byte(nil), capture.body.Bytes()...)
		current.expiresAt = time.Now().Add(resultTTL)
		close(current.done)
		time.AfterFunc(resultTTL, func() {
			mu.Lock()
			if inFlight[key] == current {
				delete(inFlight, key)
			}
			mu.Unlock()
		})
		writeResult(w, current)
	})
}

func isURLFormContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	return mediaType == "application/x-www-form-urlencoded"
}

func requestKey(r *http.Request, cookieNames []string, clientIP func(*http.Request) string, body []byte) string {
	address := clientAddress(r.RemoteAddr)
	if clientIP != nil {
		if resolved := clientIP(r); resolved != "" {
			address = resolved
		}
	}
	identity := "ip:" + address
	for _, name := range cookieNames {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			hash := sha256.Sum256([]byte(cookie.Value))
			identity = "session:" + hex.EncodeToString(hash[:])
			break
		}
	}
	bodyHash := sha256.Sum256(body)
	key := sha256.Sum256([]byte(strings.Join([]string{
		identity,
		r.Method,
		r.URL.Path,
		hex.EncodeToString(bodyHash[:]),
	}, "\x00")))
	return hex.EncodeToString(key[:])
}

func clientAddress(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err == nil {
		return host
	}
	return remote
}

func writeResult(w http.ResponseWriter, response *result) {
	for name, values := range response.header {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}

type responseCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *responseCapture) Header() http.Header { return w.header }

func (w *responseCapture) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
}

func (w *responseCapture) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(body)
}
