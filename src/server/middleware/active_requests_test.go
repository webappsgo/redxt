package middleware

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestActiveRequestLimitRejectsWithoutQueueAndRecovers(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	var enteredOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	handler := ActiveRequestLimit(func() int { return 1 })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	first := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
		close(done)
	}()
	<-entered

	busy := httptest.NewRecorder()
	handler.ServeHTTP(busy, httptest.NewRequest(http.MethodGet, "/", nil))
	if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") != "1" {
		t.Fatalf("saturated response = %d, Retry-After %q; want 503 and 1", busy.Code, busy.Header().Get("Retry-After"))
	}

	releaseOnce.Do(func() { close(release) })
	<-done
	if first.Code != http.StatusOK {
		t.Fatalf("active response = %d, want 200", first.Code)
	}
	recovered := httptest.NewRecorder()
	handler.ServeHTTP(recovered, httptest.NewRequest(http.MethodGet, "/", nil))
	if recovered.Code != http.StatusOK {
		t.Fatalf("recovered response = %d, want 200", recovered.Code)
	}
}

func TestActiveRequestLimitReadsReloadedValue(t *testing.T) {
	limit := 1
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	handler := ActiveRequestLimit(func() int { return limit })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
		close(firstDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first request did not enter handler")
	}

	limit = 2
	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/", nil))
		close(secondDone)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("second request did not use the reloaded limit")
	}
	close(release)
	for name, done := range map[string]<-chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Errorf("%s request did not finish", name)
		}
	}
	if first.Code != http.StatusNoContent || second.Code != http.StatusNoContent {
		t.Fatalf("request statuses = %d, %d; want 204, 204", first.Code, second.Code)
	}
}

func TestFileUploadRateLimitUsesPrincipalAndClientIP(t *testing.T) {
	store := NewMemoryStore()
	called := 0
	limit := config.LimitBucket{Requests: 1, Window: 3600}
	handler := FileUploadRateLimit(FileUploadRateLimitOptions{
		CurrentLimit: func() config.LimitBucket { return limit },
		Store:        store,
		ClientIP:     func(*http.Request) string { return "203.0.113.7" },
		Now:          func() time.Time { return rateClock },
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}))
	upload := func(subject string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/upload", nil)
		req.Header.Set("Content-Type", "multipart/form-data; boundary=test")
		req = WithAuthInfo(req, AuthInfo{Kind: SubjectUser, Subject: subject})
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	if got := upload("user-1"); got.Code != http.StatusOK {
		t.Fatalf("first upload status = %d, want 200", got.Code)
	}
	if got := upload("user-1"); got.Code != http.StatusTooManyRequests || got.Header().Get("Retry-After") != "3600" {
		t.Fatalf("repeated upload status = %d Retry-After %q, want 429 and 3600", got.Code, got.Header().Get("Retry-After"))
	}
	if got := upload("user-2"); got.Code != http.StatusOK {
		t.Fatalf("different principal upload status = %d, want 200", got.Code)
	}
	if called != 2 {
		t.Fatalf("upload handler calls = %d, want 2", called)
	}
}
