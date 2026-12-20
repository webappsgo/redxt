package service

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

func TestSelectOrgDHCPAddressSkipsLeasesAndReservations(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	scope := allocationTestScope()
	reserved := store.OrgDHCPReservation{
		ID: 7, OrgID: scope.OrgID, ScopeID: scope.ID, ClientIdentifier: "other", Address: "192.0.2.21", Settings: []byte(`{}`), Enabled: true,
	}
	leases := []store.OrgDHCPLease{
		allocationTestLease(scope, "client-a", "192.0.2.20", "active", now.Add(time.Hour)),
		allocationTestLease(scope, "client-b", "192.0.2.22", "declined", now.Add(time.Hour)),
	}
	got, reservationID, err := SelectOrgDHCPAddress(scope, "client-new", []store.OrgDHCPReservation{reserved}, leases, now)
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddr("192.0.2.23") || reservationID != nil {
		t.Fatalf("selected address = %s reservation %v, want 192.0.2.23 without reservation", got, reservationID)
	}
}

func TestSelectOrgDHCPAddressPrefersExistingLeaseAndReservation(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	scope := allocationTestScope()
	current := allocationTestLease(scope, "client-a", "192.0.2.25", "active", now.Add(time.Hour))
	got, reservationID, err := SelectOrgDHCPAddress(scope, "client-a", nil, []store.OrgDHCPLease{current}, now)
	if err != nil || got != netip.MustParseAddr(current.Address) || reservationID != nil {
		t.Fatalf("existing lease selection = %s, %v, %v", got, reservationID, err)
	}
	reservation := store.OrgDHCPReservation{
		ID: 9, OrgID: scope.OrgID, ScopeID: scope.ID, ClientIdentifier: "client-b", Address: "192.0.2.99", Settings: []byte(`{}`), Enabled: true,
	}
	got, reservationID, err = SelectOrgDHCPAddress(scope, "client-b", []store.OrgDHCPReservation{reservation}, nil, now)
	if err != nil || got != netip.MustParseAddr(reservation.Address) || reservationID == nil || *reservationID != reservation.ID {
		t.Fatalf("reservation selection = %s, %v, %v", got, reservationID, err)
	}
}

func TestSelectOrgDHCPAddressIgnoresExpiredLeaseAndReportsExhaustion(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	scope := allocationTestScope()
	expired := allocationTestLease(scope, "old-client", "192.0.2.20", "active", now)
	got, _, err := SelectOrgDHCPAddress(scope, "client-new", nil, []store.OrgDHCPLease{expired}, now)
	if err != nil || got != netip.MustParseAddr("192.0.2.20") {
		t.Fatalf("expired lease selection = %s, %v", got, err)
	}
	scope.PoolEnd = scope.PoolStart
	occupied := allocationTestLease(scope, "active-client", scope.PoolStart, "active", now.Add(time.Hour))
	if _, _, err := SelectOrgDHCPAddress(scope, "client-new", nil, []store.OrgDHCPLease{occupied}, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("exhausted pool error = %v, want conflict", err)
	}
}

func TestAllocateOrgDHCPLeaseClaimsAndRefreshesPersistedLease(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	owner := newUser(t, svc, "dhcp-allocator-owner")
	org := newOrg(t, svc, owner.ID, "dhcp-allocator-org")
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.21",
	})
	if err != nil {
		t.Fatal(err)
	}
	offer, err := svc.AllocateOrgDHCPLeaseWithHostname(ctx, org.ID, scope.ID, "client-a", 3600, "offered", "Host.Example")
	if err != nil {
		t.Fatal(err)
	}
	if offer.Address != "192.0.2.20" || offer.State != "offered" || offer.Hostname != "host.example" || offer.ExpiresAt == nil || !offer.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("first offer = %#v", offer)
	}
	second, err := svc.AllocateOrgDHCPLease(ctx, org.ID, scope.ID, "client-b", 3600, "offered")
	if err != nil || second.Address != "192.0.2.21" {
		t.Fatalf("second offer = %#v, %v", second, err)
	}
	ack, err := svc.AllocateOrgDHCPLease(ctx, org.ID, scope.ID, "client-a", 7200, "active")
	if err != nil {
		t.Fatal(err)
	}
	if ack.ID != offer.ID || ack.Address != offer.Address || ack.Hostname != "host.example" || ack.State != "active" || ack.ExpiresAt == nil || !ack.ExpiresAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("acknowledged lease = %#v, prior offer = %#v", ack, offer)
	}
	if _, err := svc.AllocateOrgDHCPLeaseWithHostname(ctx, org.ID, scope.ID, "invalid-name", 3600, "offered", "bad/name"); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid hostname allocation error = %v, want validation error", err)
	}
	if _, err := svc.AllocateOrgDHCPLease(ctx, org.ID, scope.ID, "client-c", 3600, "offered"); !errors.Is(err, ErrConflict) {
		t.Fatalf("exhausted pool error = %v, want conflict", err)
	}
	if _, err := svc.AllocateOrgDHCPLease(ctx, org.ID, scope.ID, "client-c", 0, "offered"); !errors.Is(err, ErrValidation) {
		t.Fatalf("zero lease duration error = %v, want validation error", err)
	}
}

func TestAllocateOrgDHCPLeaseAtAddressHonorsPoolReservationAndLeaseOwnership(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	owner := newUser(t, svc, "dhcp-request-owner")
	org := newOrg(t, svc, owner.ID, "dhcp-request-org")
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
	})
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := svc.CreateOrgDHCPReservation(ctx, org.ID, owner.ID, scope.ID, OrgDHCPReservationInput{
		ClientIdentifier: "reserved-client", Address: "192.0.2.99",
	})
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, "reserved-client", netip.MustParseAddr("192.0.2.99"), 3600, "active")
	if err != nil || reserved.Address != reservation.Address || reserved.ReservationID == nil || *reserved.ReservationID != reservation.ID {
		t.Fatalf("reserved address claim = %#v, %v", reserved, err)
	}
	for _, test := range []struct {
		client  string
		address string
	}{
		{client: "other-client", address: "192.0.2.99"},
		{client: "reserved-client", address: "192.0.2.20"},
		{client: "other-client", address: "192.0.2.10"},
		{client: "other-client", address: "192.0.2.256"},
	} {
		address, parseErr := netip.ParseAddr(test.address)
		if parseErr != nil {
			if _, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, test.client, address, 3600, "active"); !errors.Is(err, ErrValidation) {
				t.Errorf("invalid address %q error = %v, want validation error", test.address, err)
			}
			continue
		}
		if _, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, test.client, address, 3600, "active"); !errors.Is(err, ErrConflict) {
			t.Errorf("claim %s for %s error = %v, want conflict", test.address, test.client, err)
		}
	}
	dynamic, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, "dynamic-client", netip.MustParseAddr("192.0.2.25"), 3600, "offered")
	if err != nil || dynamic.Address != "192.0.2.25" || dynamic.State != "offered" {
		t.Fatalf("requested pool address claim = %#v, %v", dynamic, err)
	}
	acknowledged, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, "dynamic-client", netip.MustParseAddr("192.0.2.25"), 7200, "active")
	if err != nil || acknowledged.ID != dynamic.ID || acknowledged.Address != dynamic.Address || acknowledged.State != "active" {
		t.Fatalf("requested address acknowledgement = %#v, %v; offer = %#v", acknowledged, err, dynamic)
	}
	if _, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, "another-client", netip.MustParseAddr("192.0.2.25"), 3600, "active"); !errors.Is(err, ErrConflict) {
		t.Fatalf("occupied requested address error = %v, want conflict", err)
	}
}

func allocationTestScope() store.OrgDHCPScope {
	return store.OrgDHCPScope{
		ID: 4, OrgID: 7, Family: "ipv4", Subnet: "192.0.2.0/24",
		PoolStart: "192.0.2.20", PoolEnd: "192.0.2.40", Relay: []byte(`{}`),
		ClientOptions: []byte(`{}`), DNSUpdatePolicy: []byte(`{}`), Enabled: true,
	}
}

func allocationTestLease(scope store.OrgDHCPScope, client, address, state string, expires time.Time) store.OrgDHCPLease {
	return store.OrgDHCPLease{
		OrgID: scope.OrgID, ScopeID: scope.ID, ClientIdentifier: client, Address: address,
		State: state, StartsAt: expires.Add(-time.Hour), ExpiresAt: &expires,
	}
}
