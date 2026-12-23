package rdapclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDomainExpiryUsesIANAEndpointAndRegistrableDomain(t *testing.T) {
	expected := time.Date(2031, time.January, 2, 3, 4, 5, 0, time.UTC)
	var bootstrapHost string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"services":[[["com"],["%s/registry/"]]]}`, bootstrapHost)
		case "/registry/domain/example.com":
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":%q}]}`, expected.Format(time.RFC3339))
		default:
			t.Errorf("unexpected RDAP request path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	bootstrapHost = server.URL
	client := &Client{httpClient: server.Client(), bootstrapURL: server.URL + "/dns.json", allowNonStandardPort: true}

	got, err := client.DomainExpiry(context.Background(), "www.example.com.")
	if err != nil || !got.Equal(expected) {
		t.Fatalf("DomainExpiry = %s, %v; want %s", got, err, expected)
	}
}

func TestRDAPGetRetriesTransientStatus(t *testing.T) {
	attempts := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"events":[]}`))
	}))
	defer server.Close()
	client := &Client{httpClient: server.Client(), bootstrapURL: server.URL}
	var result rdapDomain
	if err := client.getJSON(context.Background(), server.URL, &result); err != nil {
		t.Fatalf("getJSON: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("request attempts = %d, want 2", attempts)
	}
}

func TestRegistrableDomainNormalizesIDNA(t *testing.T) {
	got, err := RegistrableDomain("www.bücher.de.")
	if err != nil || got != "xn--bcher-kva.de" {
		t.Fatalf("RegistrableDomain = %q, %v", got, err)
	}
}

func TestRDAPDomainURLRequiresHTTPSAndEscapesDomain(t *testing.T) {
	got, err := rdapDomainURL("https://rdap.example/registry/", "example.com")
	if err != nil || got != "https://rdap.example/registry/domain/example.com" {
		t.Fatalf("rdapDomainURL = %q, %v", got, err)
	}
	if _, err := rdapDomainURL("https://user:pass@rdap.example/", "example.com"); err == nil { // trufflehog:ignore
		t.Fatal("credential-bearing RDAP endpoint was accepted")
	}
	if _, err := rdapDomainURL("http://rdap.example/", "example.com"); err != nil {
		t.Fatalf("IANA HTTP endpoint was not upgraded to HTTPS: %v", err)
	}
}

func TestRDAPResponseLimitAndMediaType(t *testing.T) {
	for _, test := range []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "wrong media type", contentType: "text/plain", body: `{"events":[]}`},
		{name: "oversized", contentType: "application/json", body: `{"events":[{"eventAction":"expiration","eventDate":"` + strings.Repeat("x", maxResponse) + `"}]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", test.contentType)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			client := &Client{httpClient: server.Client()}
			var response rdapDomain
			if err := client.getJSON(context.Background(), server.URL, &response); err == nil {
				t.Fatal("invalid RDAP response was accepted")
			}
		})
	}
}

func TestRDAPPublicIPPolicy(t *testing.T) {
	for _, test := range []struct {
		address string
		want    bool
	}{
		{address: "1.1.1.1", want: true},
		{address: "2606:4700:4700::1111", want: true},
		{address: "127.0.0.1"},
		{address: "10.0.0.1"},
		{address: "169.254.169.254"},
		{address: "100.64.0.1"},
		{address: "168.63.129.16"},
		{address: "192.0.2.1"},
		{address: "2001:db8::1"},
		{address: "::ffff:127.0.0.1"},
	} {
		if got := rdapPublicIP(netip.MustParseAddr(test.address)); got != test.want {
			t.Errorf("rdapPublicIP(%s) = %t, want %t", test.address, got, test.want)
		}
	}
}

func TestRDAPTransportRejectsCleartextRedirects(t *testing.T) {
	request := &http.Request{URL: &url.URL{Scheme: "http", Host: "rdap.example"}}
	err := secureHTTPClient().CheckRedirect(request, []*http.Request{{URL: &url.URL{Scheme: "https", Host: "rdap.example"}}})
	if err == nil {
		t.Fatal("cleartext RDAP redirect was accepted")
	}
}
