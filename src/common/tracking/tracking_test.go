package tracking

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestBuildProvidesConsentGatedProviderMarkupAndBody(t *testing.T) {
	tests := []struct {
		name       string
		config     config.Tracking
		wantTag    string
		wantBody   bool
		wantScript string
	}{
		{name: "disabled", config: config.Tracking{}, wantTag: "", wantBody: false},
		{name: "google analytics 4", config: config.Tracking{Type: "google", ID: "G-ABC123"}, wantTag: "googletagmanager.com/gtag/js", wantBody: true, wantScript: "G-ABC123"},
		{name: "matomo", config: config.Tracking{Type: "matomo", ID: "3", URL: "https://analytics.example.test"}, wantTag: "/server/tracking.js", wantBody: true, wantScript: "matomo.js"},
		{name: "fathom", config: config.Tracking{Type: "fathom", ID: "ABCDEFGH"}, wantTag: "cdn.usefathom.com/script.js", wantBody: false},
		{name: "plausible", config: config.Tracking{Type: "plausible", ID: "example.test"}, wantTag: "plausible.io/js/script.js", wantBody: false},
		{name: "umami", config: config.Tracking{Type: "umami", ID: "550e8400-e29b-41d4-a716-446655440000", URL: "https://analytics.example.test"}, wantTag: "analytics.example.test/script.js", wantBody: false},
		{name: "simple", config: config.Tracking{Type: "simple"}, wantTag: "scripts.simpleanalyticscdn.com/latest.js", wantBody: false},
		{name: "cloudflare", config: config.Tracking{Type: "cloudflare", ID: "beacon"}, wantTag: "static.cloudflareinsights.com/beacon.min.js", wantBody: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := Build(test.config)
			if ok != (test.config.Type != "") {
				t.Fatalf("Build enabled = %t, want %t", ok, test.config.Type != "")
			}
			if !ok {
				return
			}
			if !strings.Contains(string(got.Tags), test.wantTag) {
				t.Errorf("provider tags %q do not contain %q", got.Tags, test.wantTag)
			}
			if (got.Body != "") != test.wantBody {
				t.Errorf("same-origin body present = %t, want %t", got.Body != "", test.wantBody)
			}
			if test.wantScript != "" && !strings.Contains(got.Body, test.wantScript) {
				t.Errorf("script body %q does not contain %q", got.Body, test.wantScript)
			}
			if strings.Contains(string(got.Tags), "window.") {
				t.Fatal("inline JavaScript leaked into the HTML tags")
			}
		})
	}
}

func TestBuildQuotesJavaScriptValuesAndRejectsUnknownType(t *testing.T) {
	got, ok := Build(config.Tracking{Type: "owa", ID: `site";window.bad=true;//`, URL: "https://analytics.example.test"})
	if !ok || strings.Contains(got.Body, `site";window.bad=true;//`) || !strings.Contains(got.Body, `site\";window.bad=true;//`) {
		t.Fatalf("OWA script body did not safely quote ID: %q", got.Body)
	}
	if _, ok := Build(config.Tracking{Type: "unlisted"}); ok {
		t.Fatal("unknown provider was enabled")
	}
}

func TestSimpleNoscriptPixel(t *testing.T) {
	if got := Noscript(config.Tracking{Type: "matomo"}); got != "" {
		t.Fatalf("non-Simple Analytics noscript = %q", got)
	}
	if got := Noscript(config.Tracking{Type: "simple"}); !strings.Contains(string(got), "noscript.gif") {
		t.Fatalf("Simple Analytics noscript pixel = %q", got)
	}
}
