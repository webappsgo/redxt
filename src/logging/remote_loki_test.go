package logging

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"syscall"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/retry"
)

type lokiRoundTripFunc func(*http.Request) (*http.Response, error)

func (f lokiRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestPushLokiRetriesOnlyBeforeRequestIsWritten(t *testing.T) {
	t.Run("connection failure before write retries", func(t *testing.T) {
		attempts := 0
		client := &http.Client{Transport: lokiRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			attempts++
			if attempts == 1 {
				return nil, syscall.ECONNREFUSED
			}
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
		})}

		err := pushLoki(context.Background(), client, "https://loki.example/loki/api/v1/push", config.RemoteLoki{}, []byte(`{"streams":[]}`), retry.Policy{Retries: 1})
		if err != nil {
			t.Fatalf("pushLoki() error = %v", err)
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2", attempts)
		}
	})

	t.Run("failure after headers does not retry", func(t *testing.T) {
		attempts := 0
		client := &http.Client{Transport: lokiRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			attempts++
			if trace := httptrace.ContextClientTrace(request.Context()); trace != nil {
				trace.WroteHeaders()
			}
			return nil, syscall.ECONNRESET
		})}

		err := pushLoki(context.Background(), client, "https://loki.example/loki/api/v1/push", config.RemoteLoki{}, []byte(`{"streams":[]}`), retry.Policy{Retries: 1})
		if err == nil {
			t.Fatal("pushLoki() error = nil, want transport failure")
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
	})

	t.Run("retryable response status does not retry POST", func(t *testing.T) {
		attempts := 0
		client := &http.Client{Transport: lokiRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
		})}

		err := pushLoki(context.Background(), client, "https://loki.example/loki/api/v1/push", config.RemoteLoki{}, []byte(`{"streams":[]}`), retry.Policy{Retries: 1})
		var deliveryErr *lokiDeliveryError
		if !errors.As(err, &deliveryErr) || deliveryErr.code != "http_5xx" {
			t.Fatalf("pushLoki() error = %v, want http_5xx delivery error", err)
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
	})
}
