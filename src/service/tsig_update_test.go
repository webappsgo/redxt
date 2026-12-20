package service

import (
	"encoding/json"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	redns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestAuthorizeTSIGUpdateAppliesZoneNameAndTypeGrants(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	key := updateAuthorizationKey(t, []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"update"},
		Names: []string{"host.example.test."}, Types: []string{"A"},
	}})
	tests := []struct {
		name  string
		zone  string
		owner string
		typ   uint16
		kind  redns.UpdateOperationKind
		want  bool
	}{
		{name: "permitted owner and type", zone: "EXAMPLE.test.", owner: "host.example.test.", typ: mdns.TypeA, kind: redns.UpdateAddRecord, want: true},
		{name: "owner outside grant", zone: "example.test.", owner: "other.example.test.", typ: mdns.TypeA, kind: redns.UpdateAddRecord},
		{name: "type outside grant", zone: "example.test.", owner: "host.example.test.", typ: mdns.TypeTXT, kind: redns.UpdateAddRecord},
		{name: "zone outside grant", zone: "other.test.", owner: "host.example.test.", typ: mdns.TypeA, kind: redns.UpdateAddRecord},
		{name: "delete all types exceeds type grant", zone: "example.test.", owner: "host.example.test.", typ: mdns.TypeANY, kind: redns.UpdateDeleteName},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			update := redns.UpdateRequest{
				ZoneName: test.zone, ZoneClass: mdns.ClassINET,
				Operations: []redns.UpdateOperation{{Kind: test.kind, Name: test.owner, Type: test.typ}},
			}
			if test.kind == redns.UpdateAddRecord {
				update.Operations[0].Record = updateAuthorizationRR(t, test.owner, test.typ)
			}
			if got := AuthorizeTSIGUpdate(key, update, at); got != test.want {
				t.Fatalf("AuthorizeTSIGUpdate() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestAuthorizeTSIGUpdateRejectsInactiveKeys(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	update := redns.UpdateRequest{
		ZoneName: "example.test.", ZoneClass: mdns.ClassINET,
		Operations: []redns.UpdateOperation{{
			Kind: redns.UpdateAddRecord, Name: "host.example.test.", Type: mdns.TypeA,
			Record: updateAuthorizationRR(t, "host.example.test.", mdns.TypeA),
		}},
	}
	key := updateAuthorizationKey(t, []TSIGGrant{{Zone: "example.test.", Actions: []string{"update"}}})
	key.ExpiresAt = &at
	if AuthorizeTSIGUpdate(key, update, at) {
		t.Fatal("expired key authorized an update")
	}
	key.ExpiresAt = nil
	key.Deprecated = true
	if AuthorizeTSIGUpdate(key, update, at) {
		t.Fatal("deprecated key authorized an update")
	}
	key.Algorithm = "hmac-md5"
	if !AuthorizeTSIGUpdate(key, update, at) {
		t.Fatal("imported deprecated HMAC-MD5 key was not accepted for legacy update interoperability")
	}
}

func TestAuthorizeACMETSIGKeyAllowsOnlyScopedTXTUpdates(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	key := updateAuthorizationKey(t, []TSIGGrant{{
		Zone: "example.test.", Actions: []string{"update"},
		Names: []string{"_acme-challenge.example.test."}, Types: []string{"TXT"},
	}})
	key.ACMEOnly = true
	allowed := redns.UpdateRequest{
		ZoneName: "example.test.", ZoneClass: mdns.ClassINET,
		Operations: []redns.UpdateOperation{{Kind: redns.UpdateDeleteRRset, Name: "_acme-challenge.example.test.", Type: mdns.TypeTXT}},
	}
	if !AuthorizeTSIGUpdate(key, allowed, at) {
		t.Fatal("ACME key rejected a scoped TXT RRset deletion")
	}
	forbidden := redns.UpdateRequest{
		ZoneName: "example.test.", ZoneClass: mdns.ClassINET,
		Operations: []redns.UpdateOperation{{
			Kind: redns.UpdateAddRecord, Name: "www.example.test.", Type: mdns.TypeTXT,
			Record: updateAuthorizationRR(t, "www.example.test.", mdns.TypeTXT),
		}},
	}
	if AuthorizeTSIGUpdate(key, forbidden, at) {
		t.Fatal("ACME key authorized an unrelated TXT name")
	}
}

func updateAuthorizationKey(t *testing.T, grants []TSIGGrant) model.TSIGKey {
	t.Helper()
	encoded, err := json.Marshal(grants)
	if err != nil {
		t.Fatal(err)
	}
	return model.TSIGKey{ID: 1, Grants: encoded}
}

func updateAuthorizationRR(t *testing.T, owner string, recordType uint16) mdns.RR {
	t.Helper()
	value := "192.0.2.10"
	if recordType == mdns.TypeTXT {
		value = `"challenge"`
	}
	record, err := mdns.NewRR(mdns.Fqdn(owner) + " 60 IN " + mdns.TypeToString[recordType] + " " + value)
	if err != nil {
		t.Fatal(err)
	}
	return record
}
