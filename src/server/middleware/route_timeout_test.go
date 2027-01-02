package middleware

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
)

type stalledReadError struct{}

func (stalledReadError) Error() string   { return "read stalled" }
func (stalledReadError) Timeout() bool   { return true }
func (stalledReadError) Temporary() bool { return true }

type stalledBody struct{}

func (stalledBody) Read([]byte) (int, error) { return 0, stalledReadError{} }
func (stalledBody) Close() error             { return nil }

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	reads  []time.Time
	writes []time.Time
}

func (w *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.reads = append(w.reads, deadline)
	return nil
}

func (w *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.writes = append(w.writes, deadline)
	return nil
}

func TestUploadStallReplacesHandlerErrorWithRequestTimeout(t *testing.T) {
	handler := RequestTimeout("upload", func() RequestTimeoutPolicy {
		return RequestTimeoutPolicy{Read: time.Second, Write: time.Second, Stall: time.Second}
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
	}))
	req := httptest.NewRequest(http.MethodPost, "/upload", nil)
	req.Body = stalledBody{}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusRequestTimeout {
		t.Fatalf("upload status = %d, want 408", response.Code)
	}
	if response.Body.String() == "" {
		t.Fatal("upload timeout response is empty")
	}
}

func TestRequestTimeoutPassesStandardAndStreamResponses(t *testing.T) {
	for _, class := range []string{"standard", "stream", "job"} {
		handler := RequestTimeout(class, func() RequestTimeoutPolicy {
			return RequestTimeoutPolicy{Read: time.Second, Write: time.Second, Stall: time.Second}
		}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		}))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
		if response.Code != http.StatusAccepted {
			t.Fatalf("class %q status = %d, want 202", class, response.Code)
		}
	}
}

func TestStandardRequestTimeoutAppliesBodyLimit(t *testing.T) {
	var tooLargeSeen bool
	handler := RequestTimeout("standard", func() RequestTimeoutPolicy {
		return RequestTimeoutPolicy{Read: time.Second, Write: time.Second, Stall: time.Second, MaxBodySize: 4}
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		var limitErr *http.MaxBytesError
		tooLargeSeen = errors.As(err, &limitErr)
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("12345"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !tooLargeSeen {
		t.Fatal("standard route read past its configured body limit")
	}
}

func TestStandardRequestTimeoutReadsReloadedDeadlines(t *testing.T) {
	policy := RequestTimeoutPolicy{Read: time.Second, Write: 2 * time.Second, Stall: time.Second}
	handler := RequestTimeout("standard", func() RequestTimeoutPolicy { return policy }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	first := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
	policy.Read = 3 * time.Second
	policy.Write = 4 * time.Second
	second := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/", nil))
	if len(second.reads) < 1 || len(second.writes) < 1 {
		t.Fatalf("reloaded deadline calls = read %d, write %d", len(second.reads), len(second.writes))
	}
	readRemaining := second.reads[0].Sub(started)
	writeRemaining := second.writes[0].Sub(started)
	if readRemaining < 2900*time.Millisecond || readRemaining > 3100*time.Millisecond {
		t.Errorf("reloaded read deadline remaining = %s, want about 3s", readRemaining)
	}
	if writeRemaining < 3900*time.Millisecond || writeRemaining > 4100*time.Millisecond {
		t.Errorf("reloaded write deadline remaining = %s, want about 4s", writeRemaining)
	}
}

func TestUploadRequestTimeoutDoesNotApplyStandardBodyLimit(t *testing.T) {
	var got string
	handler := RequestTimeout("upload", func() RequestTimeoutPolicy {
		return RequestTimeoutPolicy{Read: time.Second, Write: time.Second, Stall: time.Second, MaxBodySize: 4}
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upload body: %v", err)
		}
		got = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("12345"))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got != "12345" {
		t.Fatalf("upload body = %q, want the complete route-owned body", got)
	}
}
