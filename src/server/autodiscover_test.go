package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestBaseURL(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		headers map[string]string
		trusted bool
		want    string
	}{
		{
			name: "plain host",
			host: "example.com",
			want: "http://example.com",
		},
		{
			name: "custom port is kept",
			host: "example.com:8080",
			want: "http://example.com:8080",
		},
		{
			name: "default http port is stripped",
			host: "example.com:80",
			want: "http://example.com",
		},
		{
			name:    "trusted proxy sets scheme and host",
			host:    "internal:8080",
			headers: map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "public.example.com"},
			trusted: true,
			want:    "https://public.example.com",
		},
		{
			name:    "trusted proxy strips the default https port",
			host:    "internal:8080",
			headers: map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "public.example.com:443"},
			trusted: true,
			want:    "https://public.example.com",
		},
		{
			name:    "first value of a proxy chain wins",
			host:    "internal:8080",
			headers: map[string]string{"X-Forwarded-Host": "outer.example.com, inner.example.com"},
			trusted: true,
			want:    "http://outer.example.com",
		},
		{
			name:    "untrusted forwarded headers are ignored",
			host:    "example.com",
			headers: map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "attacker.example.net"},
			trusted: false,
			want:    "http://example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
			req.Host = tt.host
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			if got := RequestBaseURL(req, tt.trusted); got != tt.want {
				t.Errorf("RequestBaseURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBuildAutodiscovery(t *testing.T) {
	o := testOptions(t)
	req := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	req.Host = "dns.example.com"

	doc := BuildAutodiscovery(o, req)

	if doc.API.CurrentVersion != "v1" {
		t.Errorf("api.current_version = %q, want %q", doc.API.CurrentVersion, "v1")
	}
	if doc.Name == "" || doc.Version == "" {
		t.Errorf("name/version must be populated: %#v", doc)
	}
	if len(doc.URLs) != 1 || doc.URLs[0] != "http://dns.example.com" {
		t.Errorf("urls = %v, want the request origin", doc.URLs)
	}
	if doc.CLIVersions == nil || doc.AgentVersions == nil {
		t.Errorf("version maps must be present and empty without release assets: %#v", doc)
	}
}

func TestBuildAutodiscoveryIncludesConfiguredAndLearnedOriginsAndOptInOverlays(t *testing.T) {
	o := testOptions(t)
	t.Setenv("DOMAIN", "configured.example.com,second.example.com")
	o.Config.Server.Tor.PublishAddress = true
	o.Config.Server.I2P.PublishAddress = true
	o.LearnedHosts = func() []string { return []string{"learned.example.com", "second.example.com"} }
	o.OverlayAddresses = func() (string, string) { return "abc.onion", "xyz.b32.i2p" }

	req := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	req.Host = "request.example.com"
	doc := BuildAutodiscovery(o, req)

	want := []string{"http://request.example.com", "http://configured.example.com", "http://second.example.com", "http://learned.example.com"}
	if len(doc.URLs) != len(want) {
		t.Fatalf("urls = %v, want %v", doc.URLs, want)
	}
	for i := range want {
		if doc.URLs[i] != want[i] {
			t.Errorf("urls[%d] = %q, want %q", i, doc.URLs[i], want[i])
		}
	}
	if doc.Onion != "abc.onion" || doc.I2P != "xyz.b32.i2p" {
		t.Errorf("overlay addresses = (%q, %q), want exposed active addresses", doc.Onion, doc.I2P)
	}

	o.Config.Server.Tor.PublishAddress = false
	o.Config.Server.I2P.PublishAddress = false
	doc = BuildAutodiscovery(o, req)
	if doc.Onion != "" || doc.I2P != "" {
		t.Errorf("disabled overlay exposure returned addresses: %#v", doc)
	}
}

func TestAutodiscoverNeverPublishesTheAdminPath(t *testing.T) {
	// AI.md PART 14 is explicit: the admin path's obscurity is the
	// point, so it must never appear in this document.
	o := testOptions(t)
	o.Config.Server.AdminPath = "secret-control-room"

	rec := do(t, o, http.MethodGet, "/api/autodiscover", nil)
	body := rec.Body.String()

	if strings.Contains(body, "secret-control-room") {
		t.Errorf("autodiscover response leaks the admin path:\n%s", body)
	}
	if strings.Contains(body, "admin_path") {
		t.Errorf("autodiscover response contains an admin_path field:\n%s", body)
	}
}

func TestAutodiscoverResponseFormats(t *testing.T) {
	o := testOptions(t)

	t.Run("json by default", func(t *testing.T) {
		rec := do(t, o, http.MethodGet, "/api/autodiscover", map[string]string{"User-Agent": "Mozilla/5.0"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Errorf("Content-Type = %q, want %q", got, "application/json; charset=utf-8")
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=3600" {
			t.Errorf("Cache-Control = %q, want %q", got, "public, max-age=3600")
		}

		var envelope struct {
			OK   bool          `json:"ok"`
			Data Autodiscovery `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		if !envelope.OK || envelope.Data.API.CurrentVersion != "v1" {
			t.Errorf("unexpected autodiscover envelope: %#v", envelope)
		}
		for _, forbidden := range []string{"config", "cluster", "primary", "api_version", "timeout", "retry"} {
			if strings.Contains(rec.Body.String(), `"`+forbidden+`"`) {
				t.Errorf("response includes forbidden legacy field %q: %s", forbidden, rec.Body.String())
			}
		}
	})

	t.Run("text on request", func(t *testing.T) {
		rec := do(t, o, http.MethodGet, "/api/autodiscover", map[string]string{"Accept": "text/plain"})
		body := rec.Body.String()

		if !strings.Contains(body, "api.current_version: v1") {
			t.Errorf("text body missing api.current_version line:\n%s", body)
		}
		if !strings.HasSuffix(body, "\n") {
			t.Error("text body does not end in a newline")
		}
	})
}
