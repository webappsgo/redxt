package middleware

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestTransferLimiterUsesPrincipalAndIPAndExemptsAllowlist(t *testing.T) {
	limiter := NewTransferLimiter()
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var handled atomic.Int32
	defer once.Do(func() { close(release) })
	clientIP := remoteHost
	wrapped := limiter.Wrap("upload", func() int { return 1 }, clientIP, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if handled.Add(1) == 1 {
			close(entered)
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	handler := Allowlist(AllowlistOptions{
		Enabled: true,
		ClientIP: func(r *http.Request) string {
			if r.Header.Get("X-Trusted") == "yes" {
				return "trusted"
			}
			return "ordinary"
		},
		Contains: func(ip string) bool { return ip == "trusted" },
	})(wrapped)
	request := func(subject, remote string, trusted bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/upload", nil)
		req.RemoteAddr = remote
		if trusted {
			req.Header.Set("X-Trusted", "yes")
		}
		if subject != "" {
			req = WithAuthInfo(req, AuthInfo{Kind: SubjectUser, Subject: subject})
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}

	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/upload", nil)
		req.RemoteAddr = "192.0.2.1:1111"
		req = WithAuthInfo(req, AuthInfo{Kind: SubjectUser, Subject: "user-1"})
		handler.ServeHTTP(first, req)
		close(firstDone)
	}()
	<-entered

	if got := request("user-1", "192.0.2.2:2222", false); got.Code != http.StatusTooManyRequests || got.Header().Get("Retry-After") != "1" {
		t.Fatalf("same principal transfer = %d Retry-After %q, want 429 and 1", got.Code, got.Header().Get("Retry-After"))
	}
	if got := request("user-2", "192.0.2.1:3333", false); got.Code != http.StatusOK {
		t.Fatalf("different principal transfer = %d, want 200", got.Code)
	}
	if got := request("", "192.0.2.1:4444", false); got.Code != http.StatusOK {
		t.Fatalf("anonymous transfer from another peer port = %d, want 200", got.Code)
	}
	if got := request("user-1", "192.0.2.5:5555", true); got.Code != http.StatusOK {
		t.Fatalf("allowlisted transfer = %d, want 200", got.Code)
	}

	once.Do(func() { close(release) })
	<-firstDone
	if first.Code != http.StatusOK {
		t.Fatalf("first transfer = %d, want 200", first.Code)
	}
}

func TestTransferLimiterIgnoresStandardAndJobRoutes(t *testing.T) {
	limiter := NewTransferLimiter()
	called := 0
	for _, class := range []string{"standard", "job", ""} {
		handler := limiter.Wrap(class, func() int { return 1 }, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called++
			w.WriteHeader(http.StatusOK)
		}))
		for range 2 {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
			if response.Code != http.StatusOK {
				t.Fatalf("class %q status = %d, want 200", class, response.Code)
			}
		}
	}
	if called != 6 {
		t.Fatalf("handler calls = %d, want 6", called)
	}
}
