package admin

import (
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestValidTrackingSettings(t *testing.T) {
	tests := []struct {
		name  string
		value config.Tracking
		want  bool
	}{
		{name: "disabled", value: config.Tracking{}, want: true},
		{name: "matomo", value: config.Tracking{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}, want: true},
		{name: "invalid google id", value: config.Tracking{Type: "google", ID: "not-an-id"}, want: false},
		{name: "insecure self-hosted URL", value: config.Tracking{Type: "umami", ID: "a44f09d1-9ac4-4cf4-a5b6-013d343a200f", URL: "http://analytics.example.test"}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := config.ValidateTracking(test.value); (err == nil) != test.want {
				t.Fatalf("ValidateTracking(%+v) error = %v, want valid=%t", test.value, err, test.want)
			}
		})
	}
}
