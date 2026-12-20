package service

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestAuthorizeTSIGTransferRequiresUnrestrictedExactZoneGrant(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	grant := func(zone string, actions []string, names, types []string) []byte {
		t.Helper()
		value, err := json.Marshal([]TSIGGrant{{Zone: zone, Actions: actions, Names: names, Types: types}})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	base := model.TSIGKey{ID: 1, Grants: grant("example.test.", []string{"transfer"}, nil, nil)}
	if !AuthorizeTSIGTransfer(base, "EXAMPLE.test", at) {
		t.Fatal("unrestricted exact-zone transfer grant was rejected")
	}
	legacy := model.TSIGKey{ID: 2, Algorithm: "hmac-md5", Grants: base.Grants, Deprecated: true}
	if !AuthorizeTSIGTransfer(legacy, "example.test.", at) {
		t.Fatal("imported deprecated HMAC-MD5 key was not accepted for legacy transfer interoperability")
	}
	tests := []struct {
		name string
		key  model.TSIGKey
		zone string
	}{
		{name: "wrong zone", key: base, zone: "other.test."},
		{name: "notify only", key: model.TSIGKey{ID: 1, Grants: grant("example.test.", []string{"notify"}, nil, nil)}, zone: "example.test."},
		{name: "name scoped", key: model.TSIGKey{ID: 1, Grants: grant("example.test.", []string{"transfer"}, []string{"www.example.test."}, nil)}, zone: "example.test."},
		{name: "type scoped", key: model.TSIGKey{ID: 1, Grants: grant("example.test.", []string{"transfer"}, nil, []string{"A"})}, zone: "example.test."},
		{name: "ACME only", key: model.TSIGKey{ID: 1, Grants: base.Grants, ACMEOnly: true}, zone: "example.test."},
		{name: "deprecated", key: model.TSIGKey{ID: 1, Grants: base.Grants, Deprecated: true}, zone: "example.test."},
		{name: "expired", key: model.TSIGKey{ID: 1, Grants: base.Grants, ExpiresAt: &at}, zone: "example.test."},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if AuthorizeTSIGTransfer(test.key, test.zone, at) {
				t.Fatal("unauthorized transfer was allowed")
			}
		})
	}
}

func TestZoneTransferSourceAllowedMatchesCanonicalNetworks(t *testing.T) {
	networks := []string{"192.0.2.0/24", "2001:db8::/48"}
	for _, address := range []string{"192.0.2.53", "2001:db8::53"} {
		if !zoneTransferSourceAllowed(networks, address) {
			t.Errorf("zoneTransferSourceAllowed(%v, %q) = false, want true", networks, address)
		}
	}
	for _, address := range []string{"192.0.3.1", "2001:db8:1::1", "not-an-address"} {
		if zoneTransferSourceAllowed(networks, address) {
			t.Errorf("zoneTransferSourceAllowed(%v, %q) = true, want false", networks, address)
		}
	}
}
