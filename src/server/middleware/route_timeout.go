package middleware

import (
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
)

// RequestTimeoutPolicy carries the live route deadline values.
type RequestTimeoutPolicy struct {
	Read        time.Duration
	Write       time.Duration
	Stall       time.Duration
	MaxBodySize int64
}

// RequestTimeout applies the deadline contract for one declared route class.
func RequestTimeout(class string, current func() RequestTimeoutPolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policy := RequestTimeoutPolicy{Read: 30 * time.Second, Write: 30 * time.Second, Stall: config.DefaultTransferStallTimeout}
		if current != nil {
			if configured := current(); configured.Read > 0 && configured.Write > 0 && configured.Stall > 0 {
				policy = configured
			}
		}
		controller := http.NewResponseController(w)
		now := time.Now()
		switch class {
		case "", "standard", "job":
			_ = controller.SetReadDeadline(now.Add(policy.Read))
			_ = controller.SetWriteDeadline(now.Add(policy.Write))
			if r.Body != nil && r.Body != http.NoBody && policy.MaxBodySize > 0 {
				r = r.Clone(r.Context())
				r.Body = http.MaxBytesReader(w, r.Body, policy.MaxBodySize)
			}
			defer clearRequestDeadlines(controller)
			next.ServeHTTP(w, r)
		case "upload":
			clearRequestDeadlines(controller)
			body := &stalledRequestBody{body: r.Body, controller: controller, timeout: policy.Stall}
			if r.Body != nil && r.Body != http.NoBody {
				r = r.Clone(r.Context())
				r.Body = body
			}
			writer := &uploadTimeoutWriter{ResponseWriter: w, timedOut: &body.timedOut}
			defer clearRequestDeadlines(controller)
			next.ServeHTTP(writer, r)
		case "download":
			clearRequestDeadlines(controller)
			next.ServeHTTP(&stalledResponseWriter{ResponseWriter: w, controller: controller, timeout: policy.Stall}, r)
		case "stream":
			clearRequestDeadlines(controller)
			next.ServeHTTP(w, r)
		default:
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		}
	})
}

type stalledRequestBody struct {
	body       io.ReadCloser
	controller *http.ResponseController
	timeout    time.Duration
	timedOut   atomic.Bool
}

func (b *stalledRequestBody) Read(p []byte) (int, error) {
	_ = b.controller.SetReadDeadline(time.Now().Add(b.timeout))
	n, err := b.body.Read(p)
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		b.timedOut.Store(true)
	}
	return n, err
}

func (b *stalledRequestBody) Close() error {
	return b.body.Close()
}

type uploadTimeoutWriter struct {
	http.ResponseWriter
	timedOut *atomic.Bool
	started  bool
}

func (w *uploadTimeoutWriter) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	if w.timedOut.Load() {
		_ = apierror.SendErrorCode(w.ResponseWriter, apierror.CodeRequestTimeout)
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *uploadTimeoutWriter) Write(p []byte) (int, error) {
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	if w.timedOut.Load() {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

type stalledResponseWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
	timeout    time.Duration
}

func (w *stalledResponseWriter) Write(p []byte) (int, error) {
	_ = w.controller.SetWriteDeadline(time.Now().Add(w.timeout))
	return w.ResponseWriter.Write(p)
}

func (w *stalledResponseWriter) Flush() {
	_ = w.controller.SetWriteDeadline(time.Now().Add(w.timeout))
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func clearRequestDeadlines(controller *http.ResponseController) {
	_ = controller.SetReadDeadline(time.Time{})
	_ = controller.SetWriteDeadline(time.Time{})
}
