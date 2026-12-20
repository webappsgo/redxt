package service

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

func TestNormalizeOrgDHCPScopeValidatesAddressFamiliesAndRanges(t *testing.T) {
	valid := OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24",
		PoolStart: "192.0.2.20", PoolEnd: "192.0.2.80",
	}
	item, err := normalizeOrgDHCPScope(7, valid)
	if err != nil {
		t.Fatalf("normalizeOrgDHCPScope IPv4: %v", err)
	}
	if item.OrgID != 7 || string(item.ServerAssignments) != `[]` || string(item.Relay) != `{}` || string(item.ClientOptions) != `{}` || string(item.DNSUpdatePolicy) != `{}` || !item.Enabled {
		t.Fatalf("normalized DHCP scope = %#v", item)
	}

	ipv6 := valid
	ipv6.Family = "ipv6"
	ipv6.Subnet = "2001:db8:1::/64"
	ipv6.PoolStart = "2001:db8:1::20"
	ipv6.PoolEnd = "2001:db8:1::80"
	if _, err := normalizeOrgDHCPScope(7, ipv6); err != nil {
		t.Fatalf("normalizeOrgDHCPScope IPv6: %v", err)
	}

	for _, invalid := range []OrgDHCPScopeInput{
		{Family: "ipv6", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.1", PoolEnd: "192.0.2.2"},
		{Family: "ipv4", Subnet: "192.0.2.1/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.80"},
		{Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.80", PoolEnd: "192.0.2.20"},
		{Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.255"},
		{Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.80", Relay: json.RawMessage(`[]`)},
		{Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.80", ClientOptions: json.RawMessage(`null`)},
	} {
		if _, err := normalizeOrgDHCPScope(7, invalid); !errors.Is(err, ErrValidation) {
			t.Errorf("normalizeOrgDHCPScope(%#v) error = %v, want validation error", invalid, err)
		}
	}
	withRelayAssignments := valid
	withRelayAssignments.Relay = json.RawMessage(`{"assignments":[{"agent_id":"agent-a","site_id":"rack-a","interface_name":"eth0"},{"agent_id":"agent-b","site_id":"rack-b","interface_name":"eth1"}]}`)
	if _, err := normalizeOrgDHCPScope(7, withRelayAssignments); err != nil {
		t.Fatalf("normalizeOrgDHCPScope with isolated relay assignments: %v", err)
	}
	withServerAssignments := valid
	withServerAssignments.ServerAssignments = json.RawMessage(`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.2"}]`)
	if _, err := normalizeOrgDHCPScope(7, withServerAssignments); err != nil {
		t.Fatalf("normalizeOrgDHCPScope with direct server assignment: %v", err)
	}
	for _, assignments := range []string{
		`{}`,
		`[null]`,
		`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.2","script":"unsafe"}]`,
		`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.2"},{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.3"}]`,
		`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.0"}]`,
		`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"2001:db8::2"}]`,
	} {
		invalid := valid
		invalid.ServerAssignments = json.RawMessage(assignments)
		if _, err := normalizeOrgDHCPScope(7, invalid); !errors.Is(err, ErrValidation) {
			t.Errorf("normalizeOrgDHCPScope server_assignments %s error = %v, want validation error", assignments, err)
		}
	}
	for _, relay := range []string{
		`{"assignments":{}}`,
		`{"assignments":[{"agent_id":"agent-a","site_id":"rack-a","interface_name":"eth0","script":"unsafe"}]}`,
		`{"assignments":[{"agent_id":"agent-a","site_id":"rack-a","interface_name":"eth0"},{"agent_id":"agent-a","site_id":"rack-a","interface_name":"eth0"}]}`,
		`{"assignments":[{"agent_id":"agent-a","site_id":"bad site","interface_name":"eth0"}]}`,
	} {
		invalid := valid
		invalid.Relay = json.RawMessage(relay)
		if _, err := normalizeOrgDHCPScope(7, invalid); !errors.Is(err, ErrValidation) {
			t.Errorf("normalizeOrgDHCPScope relay %s error = %v, want validation error", relay, err)
		}
	}
}

func TestOrgDHCPScopePersistsDirectServerAssignments(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dhcp-direct-owner")
	org := newOrg(t, svc, owner.ID, "dhcp-direct-org")
	input := OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.80",
		ServerAssignments: json.RawMessage(`[{"node_id":"node-a","site_id":"lab-a","interface_name":"eth0","server_address":"192.0.2.2"}]`),
	}
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, input)
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	if string(scope.ServerAssignments) != string(input.ServerAssignments) {
		t.Fatalf("created server assignments = %s, want %s", scope.ServerAssignments, input.ServerAssignments)
	}
	changed := json.RawMessage(`[{"node_id":"node-a","site_id":"lab-a","interface_name":"eth1","server_address":"192.0.2.3"}]`)
	if _, err := svc.UpdateOrgDHCPScope(ctx, org.ID, owner.ID, scope.ID, OrgDHCPScopePatch{ServerAssignments: changed}); err != nil {
		t.Fatalf("UpdateOrgDHCPScope: %v", err)
	}
	loaded, err := svc.OrgDHCPScope(ctx, org.ID, owner.ID, scope.ID)
	if err != nil {
		t.Fatalf("OrgDHCPScope: %v", err)
	}
	if string(loaded.ServerAssignments) != string(changed) {
		t.Fatalf("stored server assignments = %s, want %s", loaded.ServerAssignments, changed)
	}
}

func TestCreateOrgDHCPScopeAuthorizesRelayAgentOwnership(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "relay-scope-owner")
	org := newOrg(t, svc, owner.ID, "relay-scope-org")
	otherOwner := newUser(t, svc, "relay-other-owner")
	otherOrg := newOrg(t, svc, otherOwner.ID, "relay-other-org")
	for _, agent := range []struct {
		id, ownerID string
		tokenID     int64
	}{
		{id: "owned-agent", ownerID: strconv.FormatInt(org.ID, 10), tokenID: 900001},
		{id: "foreign-agent", ownerID: strconv.FormatInt(otherOrg.ID, 10), tokenID: 900002},
	} {
		if _, err := database.ExecContext(ctx, svc.serverDB, database.TimeoutWrite,
			`INSERT INTO agents (id,name,scope,owner_id,token_id,status) VALUES (?,?,'org',?,?,'online')`,
			agent.id, agent.id, agent.ownerID, agent.tokenID); err != nil {
			t.Fatalf("insert %s: %v", agent.id, err)
		}
	}
	input := OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.10", PoolEnd: "192.0.2.100",
		Relay: json.RawMessage(`{"assignments":[{"agent_id":"owned-agent","site_id":"site-a","interface_name":"eth0"}]}`),
	}
	if _, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, input); err != nil {
		t.Fatalf("CreateOrgDHCPScope with owner's agent: %v", err)
	}
	input.Relay = json.RawMessage(`{"assignments":[{"agent_id":"foreign-agent","site_id":"site-b","interface_name":"eth1"}]}`)
	if _, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, input); !errors.Is(err, ErrValidation) {
		t.Fatalf("CreateOrgDHCPScope with another organization's agent error = %v, want validation error", err)
	}
}

func TestNormalizeOrgDHCPReservationValidatesClientAndScope(t *testing.T) {
	scope := store.OrgDHCPScope{ID: 4, OrgID: 7, Family: "ipv4", Subnet: "192.0.2.0/24"}
	item, err := normalizeOrgDHCPReservation(scope, OrgDHCPReservationInput{
		ClientIdentifier: "01:02:03:04:05:06", Address: "192.0.2.10",
	})
	if err != nil {
		t.Fatalf("normalizeOrgDHCPReservation: %v", err)
	}
	if item.OrgID != scope.OrgID || item.ScopeID != scope.ID || string(item.Settings) != `{}` || !item.Enabled {
		t.Fatalf("normalized reservation = %#v", item)
	}
	for _, invalid := range []OrgDHCPReservationInput{
		{ClientIdentifier: " ", Address: "192.0.2.10"},
		{ClientIdentifier: "aa\nbb", Address: "192.0.2.10"},
		{ClientIdentifier: "client-1", Address: "192.0.3.10"},
		{ClientIdentifier: "client-1", Address: "192.0.2.0"},
		{ClientIdentifier: "client-1", Address: "192.0.2.10", Settings: json.RawMessage(`[]`)},
	} {
		if _, err := normalizeOrgDHCPReservation(scope, invalid); !errors.Is(err, ErrValidation) {
			t.Errorf("normalizeOrgDHCPReservation(%#v) error = %v, want validation error", invalid, err)
		}
	}
	maxIdentifier := strings.Repeat("a", maxOrgDHCPClientIdentifierBytes)
	if _, err := normalizeOrgDHCPReservation(scope, OrgDHCPReservationInput{
		ClientIdentifier: maxIdentifier, Address: "192.0.2.11",
	}); err != nil {
		t.Fatalf("maximum RFC 2132 client identifier: %v", err)
	}
	if _, err := normalizeOrgDHCPReservation(scope, OrgDHCPReservationInput{
		ClientIdentifier: maxIdentifier + "a", Address: "192.0.2.11",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("oversized client identifier error = %v, want validation error", err)
	}
}

func TestValidateOrgDHCPLeaseChecksStateAddressAndTimes(t *testing.T) {
	scope := store.OrgDHCPScope{ID: 4, OrgID: 7, Family: "ipv4", Subnet: "192.0.2.0/24"}
	starts := time.Now().UTC().Add(-time.Minute)
	expires := starts.Add(time.Hour)
	lease := store.OrgDHCPLease{
		OrgID: 7, ScopeID: 4, ClientIdentifier: "01:02:03:04:05:06",
		Address: "192.0.2.40", State: "active", StartsAt: starts, ExpiresAt: &expires,
	}
	if err := validateOrgDHCPLease(scope, lease); err != nil {
		t.Fatalf("validateOrgDHCPLease: %v", err)
	}
	for _, invalid := range []store.OrgDHCPLease{
		{OrgID: 7, ScopeID: 4, ClientIdentifier: "client", Address: "192.0.2.40", State: "unknown", StartsAt: starts},
		{OrgID: 7, ScopeID: 4, ClientIdentifier: "client", Address: "192.0.2.40", State: "ACTIVE", StartsAt: starts},
		{OrgID: 7, ScopeID: 4, ClientIdentifier: "client", Address: "192.0.3.40", State: "active", StartsAt: starts},
		{OrgID: 7, ScopeID: 4, ClientIdentifier: "client", Address: "192.0.2.40", State: "active", ExpiresAt: &expires},
		{OrgID: 7, ScopeID: 4, ClientIdentifier: "client", Address: "192.0.2.40", State: "active", StartsAt: expires, ExpiresAt: &starts},
	} {
		if err := validateOrgDHCPLease(scope, invalid); !errors.Is(err, ErrValidation) {
			t.Errorf("validateOrgDHCPLease(%#v) error = %v, want validation error", invalid, err)
		}
	}
}

func TestOrgDHCPScopeRoleChecksAndOrgIsolation(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcp-owner")
	org := newOrg(t, svc, owner.ID, "dhcp-team")
	viewer := newUser(t, svc, "dhcp-viewer")
	if err := svc.store.AddMember(ctx, org.ID, viewer.ID, string(user.RoleViewer)); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	input := OrgDHCPScopeInput{Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.80"}
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, input)
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	if _, err := svc.OrgDHCPScope(ctx, org.ID, viewer.ID, scope.ID); err != nil {
		t.Fatalf("viewer OrgDHCPScope: %v", err)
	}
	if _, err := svc.CreateOrgDHCPScope(ctx, org.ID, viewer.ID, input); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer CreateOrgDHCPScope error = %v, want forbidden", err)
	}
	otherOwner := newUser(t, svc, "dhcp-other-owner")
	otherOrg := newOrg(t, svc, otherOwner.ID, "dhcp-other")
	otherScope, err := svc.CreateOrgDHCPScope(ctx, otherOrg.ID, otherOwner.ID, input)
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope in second organization: %v", err)
	}
	if _, err := svc.OrgDHCPScope(ctx, org.ID, viewer.ID, otherScope.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-organization scope lookup error = %v, want not found", err)
	}
	if err := svc.DeleteOrgDHCPScope(ctx, org.ID, owner.ID, scope.ID); err != nil {
		t.Fatalf("DeleteOrgDHCPScope with no active leases: %v", err)
	}
}
