package dhcpname

import (
	"encoding/hex"
	"testing"
)

func TestDHCIDMatchesRFC4701Examples(t *testing.T) {
	tests := []struct {
		name           string
		identifierType uint16
		identifier     string
		fqdn           string
		want           string
	}{
		{
			name:           "DHCPv6 DUID",
			identifierType: DHCIDIdentifierDUID,
			identifier:     "00010006412df166010203040506",
			fqdn:           "chi6.example.com.",
			want:           "000201636fc0b8271c82825bb1ac5c41cf5351aa69b4febd94e8f17cdb95000da48c40",
		},
		{
			name:           "DHCPv4 client identifier",
			identifierType: DHCIDIdentifierClientID,
			identifier:     "010708090a0b0c",
			fqdn:           "chi.example.com.",
			want:           "0001013920fe5d1dceb3fd0ba3379756a70d73b17009f41d58bddbfcd6a2503956d8da",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			identifier, err := hex.DecodeString(test.identifier)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DHCID(test.identifierType, identifier, test.fqdn)
			if err != nil {
				t.Fatalf("DHCID() error = %v", err)
			}
			if hex.EncodeToString(got) != test.want {
				t.Fatalf("DHCID() = %x, want %s", got, test.want)
			}
		})
	}
}

func TestDHCIDForCanonicalLeaseIdentitiesMatchesRFC4701Examples(t *testing.T) {
	for _, test := range []struct {
		identity string
		fqdn     string
		want     string
	}{
		{
			identity: "duid:00010006412df166010203040506:iaid:01020304",
			fqdn:     "chi6.example.com.",
			want:     "000201636fc0b8271c82825bb1ac5c41cf5351aa69b4febd94e8f17cdb95000da48c40",
		},
		{
			identity: "cid:ff0102030400010006412df166010203040506",
			fqdn:     "chi6.example.com.",
			want:     "000201636fc0b8271c82825bb1ac5c41cf5351aa69b4febd94e8f17cdb95000da48c40",
		},
		{
			identity: "cid:010708090a0b0c",
			fqdn:     "chi.example.com.",
			want:     "0001013920fe5d1dceb3fd0ba3379756a70d73b17009f41d58bddbfcd6a2503956d8da",
		},
		{
			identity: "hw:01:010203040506",
			fqdn:     "client.example.com.",
			want:     "000001c4b9a5b249651343158dde7bcc77169841f7a4243a572b5c283fffedeb3f75e6",
		},
	} {
		got, err := DHCIDForLeaseIdentity(test.identity, test.fqdn)
		if err != nil {
			t.Errorf("DHCIDForLeaseIdentity(%q): %v", test.identity, err)
			continue
		}
		if hex.EncodeToString(got) != test.want {
			t.Errorf("DHCIDForLeaseIdentity(%q) = %x, want %s", test.identity, got, test.want)
		}
	}
}

func TestDHCIDForLeaseIdentityRejectsNoncanonicalIdentity(t *testing.T) {
	for _, identity := range []string{
		"cid:GG", "cid:AA", "cid:ff00000000", "hw:1:010203", "hw:01:", "duid:0102:iaid:00000001",
		"duid:0001:iaid:00000001", "duid:00010001:iaid:0000000G", "client",
	} {
		if _, err := DHCIDForLeaseIdentity(identity, "host.example."); err == nil {
			t.Errorf("DHCIDForLeaseIdentity(%q) succeeded", identity)
		}
	}
}

func TestDHCIDRejectsInvalidInput(t *testing.T) {
	for _, test := range []struct {
		name           string
		identifierType uint16
		identifier     []byte
		fqdn           string
	}{
		{name: "empty identifier", identifierType: DHCIDIdentifierDUID, fqdn: "host.example."},
		{name: "unsupported identifier", identifierType: 3, identifier: []byte{1}, fqdn: "host.example."},
		{name: "relative name", identifierType: DHCIDIdentifierDUID, identifier: []byte{1}, fqdn: "host.example"},
		{name: "invalid name", identifierType: DHCIDIdentifierDUID, identifier: []byte{1}, fqdn: "bad/name."},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := DHCID(test.identifierType, test.identifier, test.fqdn); err == nil {
				t.Fatal("DHCID() succeeded for invalid input")
			}
		})
	}
}
