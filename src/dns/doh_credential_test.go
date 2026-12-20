package dns

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestDoHCredentialAuthentication(t *testing.T) {
	request, err := query("www.example.com", mdns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	handler := NewDoHHandler(testAuthoritative(Record{Name: "www", Type: "A", Class: "IN", TTL: 30, RData: "192.0.2.10", Healthy: true}), func(*http.Request) bool { return true })
	handler.SetCredentialAuthenticator(func(_ context.Context, token string) (string, bool, error) {
		if token != "secret" {
			return "", false, nil
		}
		return "dns_client_1", true, nil
	})
	call := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(request))
		req.Header.Set("Content-Type", dohMediaType)
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := call("wrong"); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid DoH credential status = %d, want 401", response.Code)
	}
	if response := call("secret"); response.Code != http.StatusOK {
		t.Fatalf("valid DoH credential status = %d, want 200: %s", response.Code, response.Body.String())
	}
}
