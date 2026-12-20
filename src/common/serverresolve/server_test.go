package serverresolve

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifyRequiresProjectDiscoveryWithoutSendingCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("autodiscovery request carried authorization %q", got)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"redxt"}}`)
	}))
	defer server.Close()
	got, err := Verify(context.Background(), server.URL+"/", "redxt", server.Client())
	if err != nil || got != server.URL {
		t.Fatalf("Verify() = %q, %v; want %q", got, err, server.URL)
	}
}

func TestResolveRedactsCandidateCredentialsFromErrors(t *testing.T) {
	candidate := "https://alice:password@example.test/path?token=secret&mode=secret#fragment-secret"
	_, tried, err := Resolve(context.Background(), []Candidate{{URL: candidate, Source: "--server", Explicit: true}}, "redxt", nil)
	if err == nil {
		t.Fatal("Resolve() error = nil, want rejected explicit URL")
	}
	for _, output := range []string{err.Error(), strings.Join(tried, ", ")} {
		for _, secret := range []string{"alice", "password", "secret", "fragment-secret"} {
			if strings.Contains(output, secret) {
				t.Errorf("resolver diagnostic leaked %q: %s", secret, output)
			}
		}
		if !strings.Contains(output, "token=xxxxx") || !strings.Contains(output, "xxxxx@example.test") {
			t.Errorf("resolver diagnostic omitted safe URL details: %s", output)
		}
	}
}

func TestVerifyRejectsNonProjectAndMalformedCandidates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"other"}}`)
	}))
	defer server.Close()
	if _, err := Verify(context.Background(), server.URL, "redxt", server.Client()); err == nil {
		t.Fatal("Verify() accepted another project's discovery document")
	}
	for _, candidate := range []string{server.URL + "?token=secret", "https://user:pass@example.test", "file:///tmp/redxt"} {
		if _, err := Verify(context.Background(), candidate, "redxt", server.Client()); err == nil {
			t.Errorf("Verify(%q) accepted malformed candidate", candidate)
		}
	}
}

func TestDomainURL(t *testing.T) {
	for _, test := range []struct {
		domain string
		port   string
		want   string
	}{
		{"redxt.test", "", "https://redxt.test"},
		{"redxt.test", "80", "http://redxt.test:80"},
		{"https://redxt.test/base", "8080", "https://redxt.test/base"},
		{"2001:db8::1", "443", "https://[2001:db8::1]:443"},
	} {
		got, err := DomainURL(test.domain, test.port)
		if err != nil || got != test.want {
			t.Errorf("DomainURL(%q, %q) = %q, %v; want %q", test.domain, test.port, got, err, test.want)
		}
	}
	if _, err := DomainURL("redxt.test", "not-a-port"); err == nil {
		t.Fatal("DomainURL accepted an invalid port")
	}
}

func TestResolveWithLanguageSendsAcceptLanguage(t *testing.T) {
	var gotLanguage string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLanguage = r.Header.Get("Accept-Language")
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"redxt"}}`)
	}))
	defer server.Close()
	got, _, err := ResolveWithLanguage(context.Background(), []Candidate{{URL: server.URL, Source: "test", Explicit: true}}, "redxt", server.Client(), "es")
	if err != nil || got != server.URL {
		t.Fatalf("ResolveWithLanguage() = %q, %v; want %q", got, err, server.URL)
	}
	if gotLanguage != "es" {
		t.Fatalf("Accept-Language = %q, want es", gotLanguage)
	}
}
