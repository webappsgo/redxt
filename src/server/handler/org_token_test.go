package handler

import (
	"testing"
	"time"
)

func TestParseOrgTokenInput(t *testing.T) {
	tests := []struct {
		name      string
		expiresIn string
		expiresAt string
		want      time.Duration
		custom    bool
		valid     bool
	}{
		{name: "default", valid: true},
		{name: "seven days", expiresIn: "7d", want: 7 * 24 * time.Hour, valid: true},
		{name: "one month", expiresIn: "1m", want: 30 * 24 * time.Hour, valid: true},
		{name: "six months", expiresIn: "6m", want: 180 * 24 * time.Hour, valid: true},
		{name: "one year", expiresIn: "1y", want: 365 * 24 * time.Hour, valid: true},
		{name: "custom UTC", expiresIn: "custom", expiresAt: "2030-01-01T00:00:00Z", custom: true, valid: true},
		{name: "missing custom date", expiresIn: "custom"},
		{name: "non UTC custom date", expiresIn: "custom", expiresAt: "2030-01-01T01:00:00+01:00"},
		{name: "custom date without custom", expiresAt: "2030-01-01T00:00:00Z"},
		{name: "unsupported preset", expiresIn: "never"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseOrgTokenInput("ci", "read", test.expiresIn, test.expiresAt)
			if (err == nil) != test.valid {
				t.Fatalf("parseOrgTokenInput error = %v, valid=%v", err, test.valid)
			}
			if err == nil && (got.ExpiresIn != test.want || got.Custom != test.custom) {
				t.Fatalf("parsed lifetime = %s/custom:%v, want %s/custom:%v", got.ExpiresIn, got.Custom, test.want, test.custom)
			}
		})
	}
}
