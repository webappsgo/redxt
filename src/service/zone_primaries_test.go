package service

import (
	"reflect"
	"testing"
)

func TestNormalizeZonePrimaries(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "canonical host and default port",
			input: []string{" DNS1.Example.test. ", "dns1.example.test"},
			want:  []string{"dns1.example.test.:53"},
		},
		{
			name:  "IPv4 and explicit port",
			input: []string{"192.0.2.53", "192.0.2.54:5353"},
			want:  []string{"192.0.2.53:53", "192.0.2.54:5353"},
		},
		{
			name:  "IPv6 and explicit port",
			input: []string{"2001:db8::53", "[2001:db8::54]:5353"},
			want:  []string{"[2001:db8::53]:53", "[2001:db8::54]:5353"},
		},
		{name: "invalid port", input: []string{"dns.example.test:0"}, wantErr: true},
		{name: "invalid host", input: []string{"bad host"}, wantErr: true},
		{name: "too many hosts", input: make([]string, 17), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeZonePrimaries(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("normalizeZonePrimaries error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("normalizeZonePrimaries = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestNormalizeZoneTransferNetworks(t *testing.T) {
	got, err := normalizeZoneTransferNetworks([]string{"192.0.2.53", "192.0.2.0/24", "2001:db8::/48", "192.0.2.0/24"})
	if err != nil {
		t.Fatalf("normalizeZoneTransferNetworks: %v", err)
	}
	want := []string{"192.0.2.53/32", "192.0.2.0/24", "2001:db8::/48"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("transfer networks = %#v, want %#v", got, want)
	}
	for _, value := range []string{"0.0.0.0/0", "::/0", "not-a-network"} {
		if _, err := normalizeZoneTransferNetworks([]string{value}); err == nil {
			t.Errorf("normalizeZoneTransferNetworks(%q) succeeded, want restricted-network error", value)
		}
	}
}

func TestSecondaryZoneRequiresPrimaryServer(t *testing.T) {
	if _, err := zoneDefaults(ZoneInput{Name: "secondary.example.test", Kind: "secondary"}); err == nil {
		t.Fatal("secondary zone without a primary server was accepted")
	}
	zone, err := zoneDefaults(ZoneInput{
		Name: "secondary.example.test", Kind: "secondary", Primaries: []string{"192.0.2.53"},
	})
	if err != nil {
		t.Fatalf("secondary zone with a primary server: %v", err)
	}
	if !reflect.DeepEqual(zone.Primaries, []string{"192.0.2.53:53"}) {
		t.Fatalf("secondary zone primaries = %#v", zone.Primaries)
	}
}

func TestZoneDefaultsNormalizesAdditionalNotifyTargets(t *testing.T) {
	zone, err := zoneDefaults(ZoneInput{
		Name: "primary.example.test", AlsoNotify: []string{"192.168.4.10", "[2001:db8::10]:5300"},
	})
	if err != nil {
		t.Fatalf("zoneDefaults: %v", err)
	}
	want := []string{"192.168.4.10:53", "[2001:db8::10]:5300"}
	if !reflect.DeepEqual(zone.AlsoNotify, want) {
		t.Fatalf("also_notify = %#v, want %#v", zone.AlsoNotify, want)
	}
}
