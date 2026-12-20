package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServerHEADKeepsGETMetadataAndSuppressesBodyAndCookies(t *testing.T) {
	o := testOptions(t)
	o.Routes.Health = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "11")
		w.Header().Set("ETag", `"health-v1"`)
		w.Header().Add("Set-Cookie", "session=refreshed; Path=/; HttpOnly")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv, err := New(o)
	if err != nil {
		t.Fatal(err)
	}

	get := httptest.NewRecorder()
	srv.handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	head := httptest.NewRecorder()
	srv.handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/server/healthz", nil))
	if head.Code != get.Code || head.Body.Len() != 0 {
		t.Fatalf("HEAD response = %d %q; GET = %d %q", head.Code, head.Body.String(), get.Code, get.Body.String())
	}
	for _, name := range []string{"Content-Type", "Content-Length", "ETag", "X-Robots-Tag"} {
		if head.Header().Get(name) != get.Header().Get(name) {
			t.Errorf("HEAD %s = %q, GET %s = %q", name, head.Header().Get(name), name, get.Header().Get(name))
		}
	}
	if len(head.Header().Values("Set-Cookie")) != 0 || len(get.Header().Values("Set-Cookie")) == 0 {
		t.Fatalf("HEAD Set-Cookie = %v; GET Set-Cookie = %v", head.Header().Values("Set-Cookie"), get.Header().Values("Set-Cookie"))
	}
}
