package retry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestIsRetryable(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil},
		{name: "wrapped deadline", err: fmt.Errorf("dial: %w", context.DeadlineExceeded), want: true},
		{name: "connection refused", err: syscall.ECONNREFUSED, want: true},
		{name: "connection reset", err: syscall.ECONNRESET, want: true},
		{name: "host unreachable", err: syscall.EHOSTUNREACH, want: true},
		{name: "dns failure", err: &net.DNSError{Err: "no such host", Name: "example.test"}, want: true},
		{name: "net timeout", err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ETIMEDOUT}, want: true},
		{name: "tls record failure", err: tls.RecordHeaderError{Msg: "bad TLS record"}, want: true},
		{name: "http 408", err: &HTTPStatusError{Status: http.StatusRequestTimeout}, want: true},
		{name: "http 429", err: &HTTPStatusError{Status: http.StatusTooManyRequests}, want: true},
		{name: "http 502", err: &HTTPStatusError{Status: http.StatusBadGateway}, want: true},
		{name: "http 503", err: &HTTPStatusError{Status: http.StatusServiceUnavailable}, want: true},
		{name: "http 504", err: &HTTPStatusError{Status: http.StatusGatewayTimeout}, want: true},
		{name: "wrapped HTTP status", err: fmt.Errorf("upstream: %w", &HTTPStatusError{Status: http.StatusBadGateway}), want: true},
		{name: "http 400", err: &HTTPStatusError{Status: http.StatusBadRequest}},
		{name: "http 404", err: &HTTPStatusError{Status: http.StatusNotFound}},
		{name: "http 500", err: &HTTPStatusError{Status: http.StatusInternalServerError}},
		{name: "http 501", err: &HTTPStatusError{Status: http.StatusNotImplemented}},
		{name: "context canceled", err: context.Canceled},
		{name: "plain error", err: errors.New("boom")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsRetryable(tt.err); got != tt.want {
				t.Fatalf("IsRetryable(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestHTTPErrorParsesRetryAfter(t *testing.T) {
	future := time.Now().UTC().Add(10 * time.Second).Truncate(time.Second)
	tests := []struct {
		name  string
		value string
		check func(time.Duration) bool
	}{
		{name: "delta seconds", value: "3", check: func(got time.Duration) bool { return got == 3*time.Second }},
		{name: "zero seconds", value: "0", check: func(got time.Duration) bool { return got == 0 }},
		{name: "HTTP date", value: future.Format(http.TimeFormat), check: func(got time.Duration) bool { return got > 0 && got <= 10*time.Second }},
		{name: "invalid value", value: "later", check: func(got time.Duration) bool { return got == 0 }},
		{name: "past date", value: time.Now().UTC().Add(-time.Second).Format(http.TimeFormat), check: func(got time.Duration) bool { return got == 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{tt.value}}}
			got := HTTPError(response)
			if got.Status != http.StatusTooManyRequests || !tt.check(got.RetryAfter) {
				t.Fatalf("HTTPError() = %+v", got)
			}
		})
	}
	if HTTPError(nil) != nil {
		t.Fatal("HTTPError(nil) must be nil")
	}
}

func TestDoWithPolicyHonorsZeroRetryAfter(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"0"}}}
	statusErr := HTTPError(response)
	calls := 0
	err := DoWithPolicy(context.Background(), Policy{Retries: 1, Delay: time.Hour}, func() error {
		calls++
		if calls == 1 {
			return statusErr
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("DoWithPolicy() = %v after %d calls, want success after immediate retry", err, calls)
	}
}

func TestDoHTTPRetriesTransientGetAndRejectsPost(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := server.Client()
	policy := Policy{Retries: 1, Delay: 0}
	response, err := DoHTTP(context.Background(), client, policy, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, server.URL, nil)
	})
	if err != nil {
		t.Fatalf("DoHTTP GET: %v", err)
	}
	_ = response.Body.Close()
	if attempts != 2 {
		t.Fatalf("GET attempts = %d, want 2", attempts)
	}
	if _, err := DoHTTP(context.Background(), client, policy, func() (*http.Request, error) {
		return http.NewRequest(http.MethodPost, server.URL, nil)
	}); err == nil {
		t.Fatal("DoHTTP accepted an automatic POST retry")
	}
}

func TestDoHTTPReadRetriesInterruptedResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
	}))
	defer server.Close()
	requests, reads := 0, 0
	err := DoHTTPRead(context.Background(), server.Client(), Policy{Retries: 1}, func() (*http.Request, error) {
		requests++
		return http.NewRequest(http.MethodGet, server.URL, nil)
	}, func(response *http.Response) error {
		reads++
		if reads == 1 {
			return io.ErrUnexpectedEOF
		}
		_, err := io.ReadAll(response.Body)
		return err
	})
	if err != nil || requests != 2 || reads != 2 {
		t.Fatalf("DoHTTPRead = %v after %d requests and %d reads, want 2 of each", err, requests, reads)
	}
}

func TestRetryWaitIsJitteredAndCapped(t *testing.T) {
	for i := 0; i < 100; i++ {
		got := retryWait(time.Second, 1, MaxBackoff)
		if got < time.Second || got > 2*time.Second {
			t.Fatalf("second retry wait = %v, want within [1s, 2s]", got)
		}
		got = retryWait(20*time.Second, 2, MaxBackoff)
		if got < 15*time.Second || got > MaxBackoff {
			t.Fatalf("capped retry wait = %v, want within [15s, 30s]", got)
		}
	}
}

func TestDoWithPolicyAttemptCountAndClassification(t *testing.T) {
	transient := &HTTPStatusError{Status: http.StatusServiceUnavailable}
	permanent := &HTTPStatusError{Status: http.StatusInternalServerError}
	tests := []struct {
		name         string
		results      []error
		wantErr      error
		wantAttempts int
	}{
		{name: "success first try", results: []error{nil}, wantAttempts: 1},
		{name: "success after retry", results: []error{transient, nil}, wantAttempts: 2},
		{name: "three retries mean four total attempts", results: []error{transient, transient, transient, transient}, wantErr: transient, wantAttempts: 4},
		{name: "500 is permanent", results: []error{permanent}, wantErr: permanent, wantAttempts: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			err := DoWithPolicy(context.Background(), Policy{Retries: 3, Retryable: func(err error) bool { return IsRetryable(err) }}, func() error {
				result := tt.results[calls]
				calls++
				return result
			})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if calls != tt.wantAttempts {
				t.Fatalf("attempts = %d, want %d", calls, tt.wantAttempts)
			}
		})
	}
}

func TestDoWithPolicyRetryAfterAndDeadline(t *testing.T) {
	lastErr := &HTTPStatusError{Status: http.StatusTooManyRequests, RetryAfter: time.Minute}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var calls atomic.Int64
	err := DoWithPolicy(ctx, Policy{Retries: 3}, func() error {
		calls.Add(1)
		return lastErr
	})
	if err != lastErr || calls.Load() != 1 {
		t.Fatalf("DoWithPolicy() = %v after %d calls, want last error after one call", err, calls.Load())
	}
}

func TestDoWithPolicyCancelledDuringWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- DoWithPolicy(ctx, Policy{Retries: 1, Delay: time.Second}, func() error {
			calls.Add(1)
			return syscall.ECONNREFUSED
		})
	}()
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("DoWithPolicy() error = %v, want context.Canceled", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1", got)
	}
}

func TestDefaultPolicy(t *testing.T) {
	policy := DefaultPolicy()
	if policy.Retries != 3 || policy.Delay != time.Second || policy.Max != MaxBackoff || policy.Retryable == nil {
		t.Fatalf("DefaultPolicy() = %+v, want three retries, one-second base, and 30-second cap", policy)
	}
}
