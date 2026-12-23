package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTrackingConnectionRetriesTransientGETResponse(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("create tracking request: %v", err)
	}
	response, err := doTrackingConnection(context.Background(), server.Client(), request)
	if err != nil {
		t.Fatalf("tracking connection request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusNoContent || requests.Load() != 2 {
		t.Fatalf("tracking response = %d after %d requests, want 204 after 2", response.StatusCode, requests.Load())
	}
}
