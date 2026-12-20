package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
)

func TestNormalizeOrgBlocklistValidatesFeedAndScope(t *testing.T) {
	urlValue := " https://feeds.example.test/domains.txt "
	typeValue := " domain "
	format := " AUTO "
	item, err := normalizeOrgBlocklist(12, OrgBlocklistInput{
		URL: &urlValue, Type: &typeValue, Format: &format, PolicyScope: json.RawMessage(`{"zones":[3]}`),
	}, nil)
	if err != nil {
		t.Fatalf("normalizeOrgBlocklist: %v", err)
	}
	if item.OrgID != 12 || item.URL != "https://feeds.example.test/domains.txt" || item.Type != "domain" || item.Format != "auto" || string(item.PolicyScope) != `{"zones":[3]}` || !item.Enabled {
		t.Fatalf("normalized feed = %#v", item)
	}
}

func TestOrgBlocklistLifecycleIsOrgScoped(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if err := database.EnsureOrgBlocklistsSchema(ctx, svc.store.DB()); err != nil {
		t.Fatalf("EnsureOrgBlocklistsSchema: %v", err)
	}
	owner := newUser(t, svc, "blocklist-owner")
	org := newOrg(t, svc, owner.ID, "blocklist-org")
	urlValue := "https://feeds.example.test/list"
	typeValue := "ip"
	format := "hosts"
	created, err := svc.CreateOrgBlocklist(ctx, org.ID, owner.ID, OrgBlocklistInput{
		URL: &urlValue, Type: &typeValue, Format: &format, PolicyScope: json.RawMessage(`{"zones":[1]}`),
	})
	if err != nil {
		t.Fatalf("CreateOrgBlocklist: %v", err)
	}
	if got, err := svc.OrgBlocklist(ctx, org.ID, owner.ID, created.ID); err != nil || got.ID != created.ID {
		t.Fatalf("OrgBlocklist = %#v, %v", got, err)
	}
	items, err := svc.OrgBlocklists(ctx, org.ID, owner.ID)
	if err != nil || len(items) != 1 {
		t.Fatalf("OrgBlocklists = %#v, %v", items, err)
	}
	disabled := false
	updated, err := svc.UpdateOrgBlocklist(ctx, org.ID, owner.ID, created.ID, OrgBlocklistInput{Enabled: &disabled})
	if err != nil || updated.Enabled {
		t.Fatalf("UpdateOrgBlocklist = %#v, %v", updated, err)
	}
	if err := svc.DeleteOrgBlocklist(ctx, org.ID, owner.ID, created.ID); err != nil {
		t.Fatalf("DeleteOrgBlocklist: %v", err)
	}
	if _, err := svc.OrgBlocklist(ctx, org.ID, owner.ID, created.ID); err != ErrNotFound {
		t.Fatalf("deleted feed lookup error = %v, want %v", err, ErrNotFound)
	}
}

func TestNormalizeOrgBlocklistRejectsUnsafeOrInvalidSettings(t *testing.T) {
	validURL := "https://feeds.example.test/list"
	validFormat := "hosts"
	validType := "ip"
	tests := []struct {
		name  string
		input OrgBlocklistInput
	}{
		{name: "missing URL", input: OrgBlocklistInput{Type: &validType}},
		{name: "missing type", input: OrgBlocklistInput{URL: &validURL, Format: &validFormat}},
		{name: "unsupported format", input: OrgBlocklistInput{URL: &validURL, Type: &validType, Format: stringPointer("json")}},
		{name: "HTTP URL", input: OrgBlocklistInput{URL: stringPointer("http://feeds.example.test/list"), Type: &validType, Format: &validFormat}},
		{name: "userinfo URL", input: OrgBlocklistInput{URL: stringPointer("https://user:pass@feeds.example.test/list"), // trufflehog:ignore
			Type: &validType, Format: &validFormat}},
		{name: "array scope", input: OrgBlocklistInput{URL: &validURL, Type: &validType, Format: &validFormat, PolicyScope: json.RawMessage(`[]`)}},
		{name: "oversized scope", input: OrgBlocklistInput{URL: &validURL, Type: &validType, Format: &validFormat, PolicyScope: json.RawMessage(`{"value":"` + strings.Repeat("a", maxOrgBlocklistScopeSize) + `"}`)}},
		{name: "cidr domain feed", input: OrgBlocklistInput{URL: &validURL, Type: stringPointer("domain"), Format: stringPointer("cidr")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := normalizeOrgBlocklist(12, tt.input, nil); err == nil {
				t.Fatal("normalizeOrgBlocklist succeeded; want validation error")
			}
		})
	}
}

func stringPointer(value string) *string { return &value }
