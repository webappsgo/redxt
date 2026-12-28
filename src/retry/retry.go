// Package retry implements the transient-failure retry and exponential
// backoff policy defined by AI.md PART 9 (ERROR HANDLING & CACHING).
package retry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"
)

// MaxBackoff is the ceiling applied to a computed exponential wait.
const MaxBackoff = 30 * time.Second

// HTTPStatusError carries an HTTP response status and its parsed Retry-After
// value without retaining response content.
type HTTPStatusError struct {
	Status        int
	RetryAfter    time.Duration
	retryAfterSet bool
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("http status %d", e.Status)
}

// HTTPStatusCode lets callers inspect the status without parsing Error().
func (e *HTTPStatusError) HTTPStatusCode() int {
	if e == nil {
		return 0
	}
	return e.Status
}

// HTTPError creates a typed error from a response. Retry-After accepts either
// a non-negative number of seconds or an HTTP date.
func HTTPError(response *http.Response) *HTTPStatusError {
	if response == nil {
		return nil
	}
	retryAfter, retryAfterSet := parseRetryAfter(response.Header.Get("Retry-After"), time.Now())
	return &HTTPStatusError{
		Status:        response.StatusCode,
		RetryAfter:    retryAfter,
		retryAfterSet: retryAfterSet,
	}
}

func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 {
			return 0, true
		}
		if seconds > int64((time.Duration(1<<63-1))/time.Second) {
			return time.Duration(1<<63 - 1), true
		}
		return time.Duration(seconds) * time.Second, true
	}
	when, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	if !when.After(now) {
		return 0, true
	}
	return when.Sub(now), true
}

// StatusCoder is implemented by errors that carry an HTTP status code.
type StatusCoder interface {
	HTTPStatusCode() int
}

// Policy describes how many times and how quickly an operation is retried.
type Policy struct {
	// Retries is the number of retries after the initial attempt.
	Retries int
	// Delay is the base delay before the first retry.
	Delay time.Duration
	// Max caps each computed exponential wait. Retry-After is not capped.
	Max time.Duration
	// Retryable overrides the default transient-error classification.
	Retryable func(error) bool
}

// DefaultPolicy returns the PART 9 defaults: three retries after the first
// attempt, a one-second base delay, and a 30-second computed-wait ceiling.
func DefaultPolicy() Policy {
	return Policy{Retries: 3, Delay: time.Second, Max: MaxBackoff, Retryable: IsRetryable}
}

// Do runs fn under the default policy.
func Do(ctx context.Context, fn func() error) error {
	return DoWithPolicy(ctx, DefaultPolicy(), fn)
}

// DoHTTP retries one idempotent HTTP request. The request factory runs for
// every attempt so callers can provide a fresh body when the method needs one.
// Transient status bodies are closed before the next attempt.
func DoHTTP(ctx context.Context, client *http.Client, policy Policy, request func() (*http.Request, error)) (*http.Response, error) {
	if client == nil || request == nil {
		return nil, errors.New("retry: HTTP client and request factory are required")
	}
	var response *http.Response
	err := DoWithPolicy(ctx, policy, func() error {
		req, err := request()
		if err != nil {
			return err
		}
		if req == nil || req.Context() == nil {
			return errors.New("retry: request factory returned an invalid request")
		}
		switch req.Method {
		case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		default:
			return fmt.Errorf("retry: HTTP method %s is not automatically retried", req.Method)
		}
		response, err = client.Do(req)
		if err != nil {
			return err
		}
		if IsRetryable(HTTPError(response)) {
			retryErr := HTTPError(response)
			_ = response.Body.Close()
			response = nil
			return retryErr
		}
		return nil
	})
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, err
	}
	return response, nil
}

// DoHTTPRead retries an idempotent request through response consumption. The
// consumer runs once per non-transient response and should return network read
// errors directly so an interrupted body can be fetched again.
func DoHTTPRead(ctx context.Context, client *http.Client, policy Policy, request func() (*http.Request, error), consume func(*http.Response) error) error {
	if client == nil || request == nil || consume == nil {
		return errors.New("retry: HTTP client, request factory, and response consumer are required")
	}
	return DoWithPolicy(ctx, policy, func() error {
		req, err := request()
		if err != nil {
			return err
		}
		if req == nil || req.Context() == nil {
			return errors.New("retry: request factory returned an invalid request")
		}
		switch req.Method {
		case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		default:
			return fmt.Errorf("retry: HTTP method %s is not automatically retried", req.Method)
		}
		response, err := client.Do(req)
		if err != nil {
			return err
		}
		if IsRetryable(HTTPError(response)) {
			retryErr := HTTPError(response)
			_ = response.Body.Close()
			return retryErr
		}
		if response.Body != nil {
			defer func() { _ = response.Body.Close() }()
		}
		return consume(response)
	})
}

// DoWithPolicy runs fn until it succeeds, a permanent error occurs, retries
// are exhausted, or the context stops the operation.
func DoWithPolicy(ctx context.Context, policy Policy, fn func() error) error {
	if ctx == nil {
		return errors.New("retry: context is required")
	}
	if fn == nil {
		return errors.New("retry: operation is required")
	}
	if policy.Retries < 0 {
		policy.Retries = 0
	}
	if policy.Max <= 0 {
		policy.Max = MaxBackoff
	}
	retryable := policy.Retryable
	if retryable == nil {
		retryable = IsRetryable
	}

	var lastErr error
	for attempt := 0; attempt <= policy.Retries; attempt++ {
		if err := fn(); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if !retryable(lastErr) || attempt == policy.Retries {
			return lastErr
		}

		wait := retryWait(policy.Delay, attempt, policy.Max)
		if statusErr, ok := statusError(lastErr); ok && (statusErr.retryAfterSet || statusErr.RetryAfter > 0) {
			wait = statusErr.RetryAfter
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
			return lastErr
		}
		if wait <= 0 {
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return lastErr
}

func retryWait(delay time.Duration, retryIndex int, maxWait time.Duration) time.Duration {
	if delay <= 0 {
		return 0
	}
	wait := delay
	for range retryIndex {
		if wait >= maxWait/2 {
			wait = maxWait
			break
		}
		wait *= 2
	}
	if wait > maxWait {
		wait = maxWait
	}
	minimum := wait / 2
	return minimum + time.Duration(rand.Int64N(int64(wait-minimum)+1))
}

func statusError(err error) (*HTTPStatusError, bool) {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) && statusErr != nil {
		return statusErr, true
	}
	return nil, false
}

// IsRetryable reports whether err is a network failure or one of the HTTP
// statuses named by the PART 9 retry contract.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	if statusErr, ok := statusError(err); ok {
		switch statusErr.Status {
		case http.StatusRequestTimeout, http.StatusTooManyRequests,
			http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		default:
			return false
		}
	}
	return IsNetworkError(err)
}

// IsNetworkError reports network failures independently of HTTP response statuses.
func IsNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	var verifyErr *tls.CertificateVerificationError
	return errors.As(err, &verifyErr)
}
