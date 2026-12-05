package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizePathCollapsesIDs(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"/users/42", "/users/:id"},
		{"/users/550e8400-e29b-41d4-a716-446655440000", "/users/:id"},
		{"/api/v1/zones", "/api/v1/zones"},
		{"", "/"},
		{"/", "/"},
	}
	for _, tc := range tests {
		if got := NormalizePath(tc.in); got != tc.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMiddlewareRecordsRequest(t *testing.T) {
	r := New("redxt")
	handler := Middleware(r, []float64{0.1, 1}, []float64{100, 1000})(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/users/42", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
	}

	r.mu.Lock()
	f := r.counters["http_requests_total"]
	r.mu.Unlock()
	key := seriesKey(map[string]string{"method": "GET", "path": "/users/:id", "status": "201"})
	if got := f.series[key].get(); got != 1 {
		t.Fatalf("http_requests_total = %v, want 1", got)
	}

	if got := r.activeRequestsDelta(0); got != 0 {
		t.Fatalf("active requests after completion = %v, want 0", got)
	}
	if delta := r.PendingHealthRequests(); delta.Total != 1 || len(delta.Buckets) != 1 || delta.Buckets[0].Requests != 1 {
		t.Fatalf("pending health request batch = %+v, want one request in one bucket", delta)
	}
}

func TestMiddlewareExcludesHealthAndMetricsFromHealthRequestCounts(t *testing.T) {
	paths := []string{
		"/server/healthz", "/healthz", "/api/healthz", "/api/v1/server/healthz.txt",
		"/server/metrics", "/server/metrics/grafana", "/metrics", "/api/metrics", "/api/metrics/prometheus",
		"/api/v1/server/metrics", "/api/v1/server/metrics/prometheus",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			r := New("redxt")
			h := Middleware(r, nil, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
			if delta := r.PendingHealthRequests(); delta.Total != 0 || len(delta.Buckets) != 0 {
				t.Fatalf("health request batch = %+v, want excluded route", delta)
			}
		})
	}
}

func TestStatusOrDefault(t *testing.T) {
	if got := statusOrDefault(0); got != http.StatusOK {
		t.Fatalf("statusOrDefault(0) = %d, want 200", got)
	}
	if got := statusOrDefault(404); got != 404 {
		t.Fatalf("statusOrDefault(404) = %d, want 404", got)
	}
}
