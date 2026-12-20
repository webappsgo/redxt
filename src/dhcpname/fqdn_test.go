package dhcpname

import (
	"errors"
	"strings"
	"testing"
)

func TestParseDHCPv4FQDN(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want ClientFQDN
		bad  bool
	}{
		{name: "wire FQDN", data: []byte{FlagEncoding | FlagServer, 0, 0, 4, 'h', 'o', 's', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}, want: ClientFQDN{Flags: FlagEncoding | FlagServer, Name: "host.example."}},
		{name: "partial wire name", data: []byte{FlagEncoding, 0, 0, 4, 'H', 'O', 'S', 'T'}, want: ClientFQDN{Flags: FlagEncoding, Name: "host"}},
		{name: "deprecated ASCII", data: []byte{0, 0, 0, 'H', 'O', 'S', 'T', '.', 'E', 'X', 'A', 'M', 'P', 'L', 'E'}, want: ClientFQDN{Name: "host.example"}},
		{name: "empty server-selected name", data: []byte{FlagEncoding, 0, 0}, want: ClientFQDN{Flags: FlagEncoding}},
		{name: "N and S conflict", data: []byte{FlagNoUpdates | FlagServer, 0, 0}, bad: true},
		{name: "compression pointer", data: []byte{FlagEncoding, 0, 0, 0xc0, 0}, bad: true},
		{name: "truncated label", data: []byte{FlagEncoding, 0, 0, 4, 'h', 'o'}, bad: true},
		{name: "bytes after root", data: []byte{FlagEncoding, 0, 0, 1, 'x', 0, 0}, bad: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseDHCPv4FQDN(test.data)
			if test.bad {
				if !errors.Is(err, ErrMalformedFQDN) {
					t.Fatalf("ParseDHCPv4FQDN() error = %v, want ErrMalformedFQDN", err)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("ParseDHCPv4FQDN() = (%#v, %v), want (%#v, nil)", got, err, test.want)
			}
		})
	}
}

func TestMarshalDHCPFQDNPreservesEncodingAndQualification(t *testing.T) {
	v4, err := MarshalDHCPv4FQDN(ClientFQDN{Flags: FlagEncoding | FlagNoUpdates, RCODE1: 255, RCODE2: 255, Name: "host.example."})
	wantV4 := []byte{FlagEncoding | FlagNoUpdates, 255, 255, 4, 'h', 'o', 's', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
	if err != nil || string(v4) != string(wantV4) {
		t.Fatalf("MarshalDHCPv4FQDN() = (%v, %v), want (%v, nil)", v4, err, wantV4)
	}
	v6, err := MarshalDHCPv6FQDN(ClientFQDN{Flags: FlagNoUpdates, Name: "host"})
	wantV6 := []byte{FlagNoUpdates, 4, 'h', 'o', 's', 't'}
	if err != nil || string(v6) != string(wantV6) {
		t.Fatalf("MarshalDHCPv6FQDN() = (%v, %v), want (%v, nil)", v6, err, wantV6)
	}
}

func TestNormalizeHostname(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		bad   bool
	}{
		{input: "Host.Example", want: "host.example"},
		{input: "node.example.", want: "node.example"},
		{input: ""},
		{input: "bad name", bad: true},
		{input: "bad/name", bad: true},
		{input: strings.Repeat("a", 64), bad: true},
	} {
		got, err := NormalizeHostname(test.input)
		if test.bad && err == nil {
			t.Errorf("NormalizeHostname(%q) = %q, want an error", test.input, got)
		} else if !test.bad && (err != nil || got != test.want) {
			t.Errorf("NormalizeHostname(%q) = (%q, %v), want (%q, nil)", test.input, got, err, test.want)
		}
	}
}

func TestParseDHCPv6FQDN(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want ClientFQDN
		bad  bool
	}{
		{name: "wire FQDN", data: []byte{DHCPv6FlagServer, 4, 'n', 'o', 'd', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}, want: ClientFQDN{Flags: DHCPv6FlagServer, Name: "node.example."}},
		{name: "partial name", data: []byte{0, 4, 'n', 'o', 'd', 'e'}, want: ClientFQDN{Name: "node"}},
		{name: "empty server-selected name", data: []byte{0}, want: ClientFQDN{}},
		{name: "RFC 4704 N bit", data: []byte{0x04}, want: ClientFQDN{Flags: 0x04}},
		{name: "RFC 4704 N and S conflict", data: []byte{0x05}, bad: true},
		{name: "reserved flag bit is ignored", data: []byte{0x08}, want: ClientFQDN{Flags: 0x08}},
		{name: "empty option", bad: true},
		{name: "truncated label", data: []byte{0, 4, 'n'}, bad: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseDHCPv6FQDN(test.data)
			if test.bad {
				if !errors.Is(err, ErrMalformedFQDN) {
					t.Fatalf("ParseDHCPv6FQDN() error = %v, want ErrMalformedFQDN", err)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("ParseDHCPv6FQDN() = (%#v, %v), want (%#v, nil)", got, err, test.want)
			}
		})
	}
}
