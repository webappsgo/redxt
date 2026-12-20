package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LoginAttemptOutcome is the result of a password-login request.
type LoginAttemptOutcome uint8

const (
	LoginAttemptUnresolved LoginAttemptOutcome = iota
	LoginAttemptFailed
	LoginAttemptSucceeded
)

type loginAttemptContextKey struct{}

type loginAttemptState struct {
	outcome LoginAttemptOutcome
}

// MarkLoginAttempt records whether a routed credential check succeeded or failed.
func MarkLoginAttempt(r *http.Request, outcome LoginAttemptOutcome) {
	if r == nil || outcome == LoginAttemptUnresolved {
		return
	}
	if state, ok := r.Context().Value(loginAttemptContextKey{}).(*loginAttemptState); ok {
		state.outcome = outcome
	}
}

// LoginAttemptOptions configures durable accounting around the auth rate limiter.
type LoginAttemptOptions struct {
	Paths    []string
	ClientIP func(*http.Request) string
	Begin    func(context.Context, string, string) (func(LoginAttemptOutcome) error, error)
	Throttle func(context.Context, string) (time.Duration, error)
	Limit    int
	OnError  func(error)
}

// LoginAttempts starts recording before rate limiting. A limiter rejection is
// counted as a failed attempt; the login handler resolves all other requests.
func LoginAttempts(opts LoginAttemptOptions) Middleware {
	if opts.Begin == nil || len(opts.Paths) == 0 {
		return passthrough
	}
	paths := make(map[string]struct{}, len(opts.Paths))
	for _, path := range opts.Paths {
		paths[path] = struct{}{}
	}
	clientIP := opts.ClientIP
	if clientIP == nil {
		clientIP = remoteHost
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := paths[r.URL.Path]; !ok {
				next.ServeHTTP(w, r)
				return
			}
			identifier := loginIdentifier(r)
			finish, err := opts.Begin(r.Context(), clientIP(r), identifier)
			if err != nil {
				if opts.OnError != nil {
					opts.OnError(err)
				}
				next.ServeHTTP(w, r)
				return
			}
			if opts.Throttle != nil {
				retryAfter, throttleErr := opts.Throttle(r.Context(), clientIP(r))
				if throttleErr != nil {
					if opts.OnError != nil {
						opts.OnError(throttleErr)
					}
				} else if retryAfter > 0 {
					if err := finish(LoginAttemptFailed); err != nil && opts.OnError != nil {
						opts.OnError(err)
					}
					writeRateLimited(w, Decision{Limit: opts.Limit, RetryAfter: retryAfter})
					return
				}
			}
			state := &loginAttemptState{}
			r = r.WithContext(context.WithValue(r.Context(), loginAttemptContextKey{}, state))
			recorder := &statusResponseWriter{ResponseWriter: w}
			next.ServeHTTP(recorder, r)
			if recorder.status == http.StatusTooManyRequests && state.outcome == LoginAttemptUnresolved {
				state.outcome = LoginAttemptFailed
			}
			if err := finish(state.outcome); err != nil && opts.OnError != nil {
				opts.OnError(err)
			}
		})
	}
}

type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func loginIdentifier(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if contentType == "application/json" || strings.HasSuffix(contentType, "+json") {
		var input struct {
			Identifier string `json:"identifier"`
		}
		if json.Unmarshal(body, &input) == nil {
			return input.Identifier
		}
		return ""
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	return values.Get("identifier")
}
