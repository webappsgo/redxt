package formguard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMiddlewareReplaysIdenticalConcurrentPost(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(started)
		<-release
		w.Header().Set("Location", "/saved")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "saved")
	}), []string{"session"}, nil)

	request := func() *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("name=value"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "session", Value: "owner"})
		handler.ServeHTTP(recorder, req)
		return recorder
	}

	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- request() }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first POST did not reach handler")
	}
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() { second <- request() }()
	time.Sleep(20 * time.Millisecond)
	close(release)

	for name, response := range map[string]<-chan *httptest.ResponseRecorder{"first": first, "duplicate": second} {
		select {
		case got := <-response:
			if got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/saved" || got.Body.String() != "saved" {
				t.Errorf("%s response = %d %q %q", name, got.Code, got.Header().Get("Location"), got.Body.String())
			}
		case <-time.After(time.Second):
			t.Errorf("%s POST did not finish", name)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("handler calls = %d, want 1", got)
	}
	completedRepeat := request()
	if completedRepeat.Code != http.StatusSeeOther || completedRepeat.Header().Get("Location") != "/saved" || completedRepeat.Body.String() != "saved" {
		t.Fatalf("completed duplicate response = %d %q %q", completedRepeat.Code, completedRepeat.Header().Get("Location"), completedRepeat.Body.String())
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("handler calls after completed duplicate = %d, want 1", got)
	}
}

func TestMiddlewareLeavesNonFormBodyLimitsToRoute(t *testing.T) {
	var got string
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		got = string(body)
		w.WriteHeader(http.StatusNoContent)
	}), nil, nil, 4)
	request := httptest.NewRequest(http.MethodPost, "/api/action", strings.NewReader(`{"value":123}`))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if got != `{"value":123}` {
		t.Fatalf("non-form body = %q, want the full JSON body", got)
	}
}

func TestMiddlewareLeavesMultipartBodyLimitsToRoute(t *testing.T) {
	var got string
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		got = string(body)
		w.WriteHeader(http.StatusNoContent)
	}), nil, nil, 4)
	request := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("file-content"))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if got != "file-content" {
		t.Fatalf("multipart body = %q, want the complete route-owned body", got)
	}
}

func TestMiddlewareRejectsOversizedFormBodyBeforeHandler(t *testing.T) {
	calls := 0
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}), nil, nil, 4)
	request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("name=value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var envelope struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("error response is not JSON: %s", response.Body.String())
	}
	if response.Code != http.StatusRequestEntityTooLarge || envelope.Error != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("oversized form response = %d %q: %s", response.Code, envelope.Error, response.Body.String())
	}
	if calls != 0 {
		t.Fatalf("oversized body reached handler %d times", calls)
	}
}

func TestMiddlewareReadsReloadedFormBodyLimit(t *testing.T) {
	limit := int64(4)
	calls := 0
	handler := MiddlewareWithBodyLimit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}), nil, nil, func() int64 { return limit })
	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("name=value"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := post(); response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("initial form response = %d, want 413", response.Code)
	}
	limit = 64
	if response := post(); response.Code != http.StatusNoContent {
		t.Fatalf("reloaded form response = %d, want 204", response.Code)
	}
	if calls != 1 {
		t.Fatalf("form handler calls = %d, want 1", calls)
	}
}

func TestMiddlewareDoesNotCaptureJSONPosts(t *testing.T) {
	calls := 0
	handler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = io.WriteString(w, "response")
	}), nil, nil)
	for range 2 {
		req := httptest.NewRequest(http.MethodPost, "/api/action", strings.NewReader(`{"action":"run"}`))
		req.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	if calls != 2 {
		t.Fatalf("JSON handler calls = %d, want 2", calls)
	}
}

func TestRequestKeySeparatesBodyPathAndSession(t *testing.T) {
	first := httptest.NewRequest(http.MethodPost, "/one", strings.NewReader("a=1"))
	first.RemoteAddr = "192.0.2.1:1234"
	first.AddCookie(&http.Cookie{Name: "session", Value: "first"})
	otherBody := httptest.NewRequest(http.MethodPost, "/one", strings.NewReader("a=2"))
	otherBody.RemoteAddr = first.RemoteAddr
	otherBody.AddCookie(&http.Cookie{Name: "session", Value: "first"})
	otherPath := httptest.NewRequest(http.MethodPost, "/two", strings.NewReader("a=1"))
	otherPath.RemoteAddr = first.RemoteAddr
	otherPath.AddCookie(&http.Cookie{Name: "session", Value: "first"})
	otherSession := httptest.NewRequest(http.MethodPost, "/one", strings.NewReader("a=1"))
	otherSession.RemoteAddr = first.RemoteAddr
	otherSession.AddCookie(&http.Cookie{Name: "session", Value: "second"})

	key := requestKey(first, []string{"session"}, nil, []byte("a=1"))
	for name, request := range map[string]*http.Request{"body": otherBody, "path": otherPath, "session": otherSession} {
		if got := requestKey(request, []string{"session"}, nil, []byte(map[string]string{"body": "a=2", "path": "a=1", "session": "a=1"}[name])); got == key {
			t.Errorf("%s produced the same request key", name)
		}
	}
}
