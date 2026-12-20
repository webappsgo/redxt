package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestOrgDHCPStorageIsScopedAndPreservesLeaseHistory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-owner", "dhcp-owner@example.test")
	otherOwner := makeUser(t, s, "dhcp-other", "dhcp-other@example.test")
	org := makeOrg(t, s, "dhcp-org", owner.ID)
	otherOrg := makeOrg(t, s, "dhcp-other-org", otherOwner.ID)

	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.50", PoolEnd: "192.0.2.100",
		Relay: json.RawMessage(`{"address":"192.0.2.1"}`), ClientOptions: json.RawMessage(`{"router":"192.0.2.1"}`),
		DNSUpdatePolicy: json.RawMessage(`{"enabled":true}`),
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	if scope.ID < 1 || !scope.Enabled || scope.OrgID != org.ID || string(scope.ClientOptions) != `{"router":"192.0.2.1"}` {
		t.Fatalf("created scope = %#v", scope)
	}
	if _, err := s.OrgDHCPScope(ctx, otherOrg.ID, scope.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org scope lookup error = %v, want not found", err)
	}
	if scopes, total, err := s.ListOrgDHCPScope(ctx, org.ID, 20, 0); err != nil || total != 1 || len(scopes) != 1 {
		t.Fatalf("ListOrgDHCPScope = %d items, total %d, error %v", len(scopes), total, err)
	}

	reservation, err := s.CreateOrgDHCPReservation(ctx, OrgDHCPReservation{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "duid:00:01:00:01:aa", Address: "192.0.2.60",
		Settings: json.RawMessage(`{"hostname":"printer"}`),
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPReservation: %v", err)
	}
	if reservations, total, err := s.ListOrgDHCPReservations(ctx, org.ID, scope.ID, 20, 0); err != nil || total != 1 || len(reservations) != 1 {
		t.Fatalf("ListOrgDHCPReservations = %d items, total %d, error %v", len(reservations), total, err)
	}
	if _, err := s.OrgDHCPReservation(ctx, otherOrg.ID, scope.ID, reservation.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org reservation lookup error = %v, want not found", err)
	}
	lease, err := s.CreateOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ReservationID: &reservation.ID,
		ClientIdentifier: reservation.ClientIdentifier, Address: reservation.Address, Hostname: "printer",
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPLease: %v", err)
	}
	if lease.State != "active" || lease.ReservationID == nil || *lease.ReservationID != reservation.ID {
		t.Fatalf("created lease = %#v", lease)
	}
	if err := s.DeleteOrgDHCPReservation(ctx, org.ID, scope.ID, reservation.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete reservation with active lease error = %v, want conflict", err)
	}
	if err := s.DeleteOrgDHCPScope(ctx, org.ID, scope.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete scope with active lease error = %v, want conflict", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'offered' WHERE org_id = ? AND id = ?`, org.ID, lease.ID); err != nil {
		t.Fatalf("mark lease offered: %v", err)
	}
	if err := s.DeleteOrgDHCPScope(ctx, org.ID, scope.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete scope with offered lease error = %v, want conflict", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'active' WHERE org_id = ? AND id = ?`, org.ID, lease.ID); err != nil {
		t.Fatalf("restore active lease: %v", err)
	}
	if leases, total, err := s.ListOrgDHCPLeases(ctx, otherOrg.ID, 0, "", 20, 0); err != nil || total != 0 || len(leases) != 0 {
		t.Fatalf("cross-org lease list = %d items, total %d, error %v", len(leases), total, err)
	}

	lease, err = s.ReleaseOrgDHCPLease(ctx, org.ID, lease.ID)
	if err != nil || lease.State != "released" {
		t.Fatalf("ReleaseOrgDHCPLease = state %q, error %v", lease.State, err)
	}
	newLease, err := s.CreateOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ReservationID: &reservation.ID,
		ClientIdentifier: reservation.ClientIdentifier, Address: reservation.Address, Hostname: "printer",
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPLease after release: %v", err)
	}
	leases, total, err := s.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "", 20, 0)
	if err != nil || total != 2 || len(leases) != 2 {
		t.Fatalf("lease history = %d items, total %d, error %v", len(leases), total, err)
	}
	if _, err := s.ReleaseOrgDHCPLease(ctx, org.ID, newLease.ID); err != nil {
		t.Fatalf("release replacement lease: %v", err)
	}
	if err := s.DeleteOrgDHCPReservation(ctx, org.ID, scope.ID, reservation.ID); err != nil {
		t.Fatalf("DeleteOrgDHCPReservation: %v", err)
	}
	if _, err := s.OrgDHCPReservation(ctx, org.ID, scope.ID, reservation.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled reservation lookup error = %v, want not found", err)
	}
	if err := s.DeleteOrgDHCPScope(ctx, org.ID, scope.ID); err != nil {
		t.Fatalf("DeleteOrgDHCPScope: %v", err)
	}
	if _, err := s.OrgDHCPScope(ctx, org.ID, scope.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled scope lookup error = %v, want not found", err)
	}
	if _, err := s.OrgDHCPLease(ctx, otherOrg.ID, lease.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org lease lookup error = %v, want not found", err)
	}
}

func TestClaimOrgDHCPLeaseRequiresMatchingReservationIdentity(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-claim-owner", "dhcp-claim-owner@example.test")
	org := makeOrg(t, s, "dhcp-claim-org", owner.ID)
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
	})
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := s.CreateOrgDHCPReservation(ctx, OrgDHCPReservation{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "reserved-client", Address: "192.0.2.25",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	claim := OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: reservation.ClientIdentifier,
		Address: reservation.Address, State: "active", StartsAt: now, ExpiresAt: &expires,
	}
	if _, err := s.ClaimOrgDHCPLease(ctx, claim, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("claim without reservation reference error = %v, want conflict", err)
	}
	wrongID := reservation.ID + 1
	claim.ReservationID = &wrongID
	if _, err := s.ClaimOrgDHCPLease(ctx, claim, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("claim with mismatched reservation error = %v, want conflict", err)
	}
	claim.ReservationID = &reservation.ID
	lease, err := s.ClaimOrgDHCPLease(ctx, claim, now)
	if err != nil || lease.ReservationID == nil || *lease.ReservationID != reservation.ID {
		t.Fatalf("claim with matching reservation = %#v, %v", lease, err)
	}
}
