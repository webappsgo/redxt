package dns

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestDoHSupportsGETAndPOST(t *testing.T) {
	request := query("www.example.com", mdns.TypeA)
	wire, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	handler := NewDoHHandler(testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true,
	}), func(*http.Request) bool { return true })
	tests := []struct {
		name string
		req  *http.Request
	}{
		{
			name: "GET",
			req: httptest.NewRequest(http.MethodGet,
				"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(wire), nil),
		},
		{
			name: "POST",
			req:  httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire)),
		},
	}
	tests[1].req.Header.Set("Content-Type", dohMediaType)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, tt.req)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
			}
			if got := response.Header().Get("Content-Type"); got != dohMediaType {
				t.Fatalf("Content-Type = %q, want %q", got, dohMediaType)
			}
			var message mdns.Msg
			if err := message.Unpack(response.Body.Bytes()); err != nil {
				t.Fatalf("unpack response: %v", err)
			}
			if message.Rcode != mdns.RcodeSuccess || len(message.Answer) != 1 {
				t.Fatalf("response = %#v, want one successful DNS answer", message)
			}
		})
	}
}

func TestDoHRejectsInvalidHTTPRequests(t *testing.T) {
	tests := []struct {
		name string
		req  *http.Request
		want int
	}{
		{name: "unsupported method", req: httptest.NewRequest(http.MethodPut, "/dns-query", nil), want: http.StatusMethodNotAllowed},
		{name: "missing GET payload", req: httptest.NewRequest(http.MethodGet, "/dns-query", nil), want: http.StatusBadRequest},
		{name: "wrong POST content type", req: httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader([]byte{1})), want: http.StatusUnsupportedMediaType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			NewDoHHandler(testAuthoritative(), func(*http.Request) bool { return true }).ServeHTTP(response, tt.req)
			if response.Code != tt.want {
				t.Fatalf("status = %d, want %d", response.Code, tt.want)
			}
		})
	}
}

func TestDoHRequiresHTTPS(t *testing.T) {
	response := httptest.NewRecorder()
	NewDoHHandler(testAuthoritative()).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/dns-query?dns=AQID", nil))
	if response.Code != http.StatusUpgradeRequired {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUpgradeRequired)
	}
}
