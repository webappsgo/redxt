package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/webappsgo/redxt/src/database"
)

func TestOrgBlocklistsStayWithinOrganization(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := database.EnsureOrgBlocklistsSchema(ctx, s.DB()); err != nil {
		t.Fatalf("EnsureOrgBlocklistsSchema: %v", err)
	}
	firstOwner := makeUser(t, s, "blocklist-first", "blocklist-first@example.test")
	secondOwner := makeUser(t, s, "blocklist-second", "blocklist-second@example.test")
	firstOrg := makeOrg(t, s, "blocklist-first-org", firstOwner.ID)
	secondOrg := makeOrg(t, s, "blocklist-second-org", secondOwner.ID)
	created, err := s.CreateOrgBlocklist(ctx, OrgBlocklist{
		OrgID: firstOrg.ID, URL: "https://feed.example.test/list", Format: "hosts",
		PolicyScope: json.RawMessage(`{"zones":[1]}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateOrgBlocklist: %v", err)
	}
	if created.ID < 1 || string(created.PolicyScope) != `{"zones":[1]}` || created.OrgID != firstOrg.ID {
		t.Fatalf("created blocklist = %#v", created)
	}
	if _, err := s.OrgBlocklistByID(ctx, secondOrg.ID, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org OrgBlocklistByID error = %v, want %v", err, ErrNotFound)
	}
	items, err := s.OrgBlocklists(ctx, secondOrg.ID)
	if err != nil {
		t.Fatalf("OrgBlocklists: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("other organization's feeds = %#v, want empty", items)
	}
}
