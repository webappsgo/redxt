package main

import "testing"

func TestFormatBuildDate(t *testing.T) {
	tests := []struct {
		name  string
		epoch int64
		want  string
	}{
		{name: "unset", epoch: 0, want: "N/A"},
		{name: "negative", epoch: -1, want: "N/A"},
		{name: "UTC", epoch: 1765112713, want: "2025-12-07T13:05:13Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatBuildDate(tt.epoch); got != tt.want {
				t.Fatalf("formatBuildDate(%d) = %q, want %q", tt.epoch, got, tt.want)
			}
		})
	}
}
