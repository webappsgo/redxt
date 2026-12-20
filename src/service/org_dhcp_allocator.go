package service

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/dhcpname"
	"github.com/webappsgo/redxt/src/server/store"
)

const orgDHCPAllocationPageSize = 200

// SelectOrgDHCPAddress chooses a stable lease, reservation, or free pool
// address for one client without mutating lease state.
func SelectOrgDHCPAddress(scope store.OrgDHCPScope, clientIdentifier string, reservations []store.OrgDHCPReservation, leases []store.OrgDHCPLease, now time.Time) (netip.Addr, *int64, error) {
	if err := validateOrgDHCPScope(scope); err != nil {
		return netip.Addr{}, nil, err
	}
	if clientIdentifier == "" || len(clientIdentifier) > maxOrgDHCPClientIdentifierBytes || strings.TrimSpace(clientIdentifier) != clientIdentifier {
		return netip.Addr{}, nil, validationError("client identifier must be present and at most 514 bytes")
	}
	for _, char := range clientIdentifier {
		if char < 0x21 || char > 0x7e {
			return netip.Addr{}, nil, validationError("client identifier must contain printable non-space ASCII characters")
		}
	}
	if now.IsZero() {
		return netip.Addr{}, nil, validationError("allocation time is required")
	}
	now = now.UTC()
	start, _ := netip.ParseAddr(scope.PoolStart)
	end, _ := netip.ParseAddr(scope.PoolEnd)
	occupied := make([]netip.Addr, 0, len(reservations)+len(leases))
	reservationForClient := (*store.OrgDHCPReservation)(nil)
	for index := range reservations {
		reservation := &reservations[index]
		if !reservation.Enabled {
			continue
		}
		if err := validateOrgDHCPReservation(scope, *reservation); err != nil {
			return netip.Addr{}, nil, err
		}
		address, _ := netip.ParseAddr(reservation.Address)
		if reservation.ClientIdentifier == clientIdentifier {
			reservationForClient = reservation
		} else {
			occupied = append(occupied, address)
		}
	}
	var existing *store.OrgDHCPLease
	for index := range leases {
		lease := &leases[index]
		if lease.State != "offered" && lease.State != "active" && lease.State != "renewing" && lease.State != "rebinding" && lease.State != "declined" {
			continue
		}
		if lease.ExpiresAt != nil && !lease.ExpiresAt.After(now) {
			continue
		}
		if err := validateOrgDHCPLease(scope, *lease); err != nil {
			return netip.Addr{}, nil, err
		}
		address, _ := netip.ParseAddr(lease.Address)
		if lease.ClientIdentifier == clientIdentifier && lease.State != "declined" {
			existing = lease
			continue
		}
		occupied = append(occupied, address)
	}
	if reservationForClient != nil {
		address, _ := netip.ParseAddr(reservationForClient.Address)
		for _, used := range occupied {
			if used == address {
				return netip.Addr{}, nil, ErrConflict
			}
		}
		reservationID := reservationForClient.ID
		return address, &reservationID, nil
	}
	if existing != nil {
		address, _ := netip.ParseAddr(existing.Address)
		return address, cloneInt64(existing.ReservationID), nil
	}
	for index := range reservations {
		reservation := reservations[index]
		if !reservation.Enabled || reservation.ClientIdentifier == clientIdentifier {
			continue
		}
		address, _ := netip.ParseAddr(reservation.Address)
		if address.Compare(start) >= 0 && address.Compare(end) <= 0 {
			occupied = append(occupied, address)
		}
	}
	occupied = filterAddresses(occupied, start, end)
	sort.Slice(occupied, func(i, j int) bool { return occupied[i].Compare(occupied[j]) < 0 })
	candidate := start
	for _, address := range occupied {
		if address.Compare(candidate) < 0 {
			continue
		}
		if address != candidate {
			break
		}
		candidate = candidate.Next()
		if !candidate.IsValid() {
			break
		}
	}
	if !candidate.IsValid() || candidate.Compare(end) > 0 {
		return netip.Addr{}, nil, ErrConflict
	}
	return candidate, nil, nil
}

// AllocateOrgDHCPLease chooses and atomically claims an address for a packet
// service request. State is offered for a DHCPOFFER and active for a DHCPACK.
func (s *Service) AllocateOrgDHCPLease(ctx context.Context, orgID, scopeID int64, clientIdentifier string, leaseSeconds uint32, state string) (store.OrgDHCPLease, error) {
	return s.AllocateOrgDHCPLeaseWithHostname(ctx, orgID, scopeID, clientIdentifier, leaseSeconds, state, "")
}

// AllocateOrgDHCPLeaseWithHostname stores a validated client name with the
// atomically claimed address.
func (s *Service) AllocateOrgDHCPLeaseWithHostname(ctx context.Context, orgID, scopeID int64, clientIdentifier string, leaseSeconds uint32, state, hostname string) (store.OrgDHCPLease, error) {
	if leaseSeconds == 0 || (state != "offered" && state != "active") {
		return store.OrgDHCPLease{}, validationError("lease duration and DHCP allocation state are required")
	}
	normalizedHostname, err := dhcpname.NormalizeHostname(hostname)
	if err != nil {
		return store.OrgDHCPLease{}, validationError("DHCP client hostname is invalid")
	}
	hostname = normalizedHostname
	scope, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPLease{}, mapStoreErr(err)
	}
	reservations, err := s.orgDHCPReservationsForAllocation(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPLease{}, err
	}
	leases, err := s.orgDHCPLeasesForAllocation(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPLease{}, err
	}
	now := s.clock().UTC()
	address, reservationID, err := SelectOrgDHCPAddress(scope, clientIdentifier, reservations, leases, now)
	if err != nil {
		return store.OrgDHCPLease{}, err
	}
	expiresAt := now.Add(time.Duration(leaseSeconds) * time.Second)
	claimed, err := s.store.ClaimOrgDHCPLease(ctx, store.OrgDHCPLease{
		OrgID: orgID, ScopeID: scopeID, ReservationID: reservationID,
		ClientIdentifier: clientIdentifier, Address: address.String(), Hostname: hostname, State: state,
		StartsAt: now, ExpiresAt: &expiresAt,
	}, now)
	if err != nil {
		return store.OrgDHCPLease{}, mapStoreErr(err)
	}
	if claimed.OrgID != orgID || claimed.ScopeID != scopeID || claimed.ClientIdentifier != clientIdentifier || claimed.Address != address.String() || !orgDHCPClaimStateMatches(state, claimed.State) {
		return store.OrgDHCPLease{}, errors.New("service: DHCP store returned an invalid lease claim")
	}
	return claimed, nil
}

// AllocateOrgDHCPLeaseAtAddress atomically claims the requested address when
// it is valid for this client, scope, reservation, and current lease state.
func (s *Service) AllocateOrgDHCPLeaseAtAddress(ctx context.Context, orgID, scopeID int64, clientIdentifier string, address netip.Addr, leaseSeconds uint32, state string) (store.OrgDHCPLease, error) {
	return s.AllocateOrgDHCPLeaseAtAddressWithHostname(ctx, orgID, scopeID, clientIdentifier, address, leaseSeconds, state, "")
}

// AllocateOrgDHCPLeaseAtAddressWithHostname stores a validated client name
// while atomically claiming the requested address.
func (s *Service) AllocateOrgDHCPLeaseAtAddressWithHostname(ctx context.Context, orgID, scopeID int64, clientIdentifier string, address netip.Addr, leaseSeconds uint32, state, hostname string) (store.OrgDHCPLease, error) {
	if leaseSeconds == 0 || (state != "offered" && state != "active") {
		return store.OrgDHCPLease{}, validationError("lease duration and DHCP allocation state are required")
	}
	normalizedHostname, err := dhcpname.NormalizeHostname(hostname)
	if err != nil {
		return store.OrgDHCPLease{}, validationError("DHCP client hostname is invalid")
	}
	hostname = normalizedHostname
	if !address.IsValid() || address.Is4In6() || clientIdentifier == "" || len(clientIdentifier) > maxOrgDHCPClientIdentifierBytes || strings.TrimSpace(clientIdentifier) != clientIdentifier {
		return store.OrgDHCPLease{}, validationError("client identifier and requested address are invalid")
	}
	for _, char := range clientIdentifier {
		if char < 0x21 || char > 0x7e {
			return store.OrgDHCPLease{}, validationError("client identifier must contain printable non-space ASCII characters")
		}
	}
	scope, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPLease{}, mapStoreErr(err)
	}
	prefix, err := netip.ParsePrefix(scope.Subnet)
	if err != nil || !sameDHCPAddressFamily(scope.Family, address) || !prefix.Contains(address) || !usableDHCPScopeAddress(prefix, address) {
		return store.OrgDHCPLease{}, ErrConflict
	}
	reservations, err := s.orgDHCPReservationsForAllocation(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPLease{}, err
	}
	leases, err := s.orgDHCPLeasesForAllocation(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPLease{}, err
	}
	var reservationID *int64
	for _, reservation := range reservations {
		if !reservation.Enabled {
			continue
		}
		if err := validateOrgDHCPReservation(scope, reservation); err != nil {
			return store.OrgDHCPLease{}, err
		}
		reservedAddress, _ := netip.ParseAddr(reservation.Address)
		if reservation.ClientIdentifier == clientIdentifier {
			if reservedAddress != address {
				return store.OrgDHCPLease{}, ErrConflict
			}
			id := reservation.ID
			reservationID = &id
		} else if reservedAddress == address {
			return store.OrgDHCPLease{}, ErrConflict
		}
	}
	start, _ := netip.ParseAddr(scope.PoolStart)
	end, _ := netip.ParseAddr(scope.PoolEnd)
	if reservationID == nil && (address.Compare(start) < 0 || address.Compare(end) > 0) {
		return store.OrgDHCPLease{}, ErrConflict
	}
	now := s.clock().UTC()
	for _, lease := range leases {
		if lease.State != "offered" && lease.State != "active" && lease.State != "renewing" && lease.State != "rebinding" && lease.State != "declined" {
			continue
		}
		if lease.ExpiresAt != nil && !lease.ExpiresAt.After(now) {
			continue
		}
		if err := validateOrgDHCPLease(scope, lease); err != nil {
			return store.OrgDHCPLease{}, err
		}
		leaseAddress, _ := netip.ParseAddr(lease.Address)
		if leaseAddress == address && (lease.ClientIdentifier != clientIdentifier || lease.State == "declined") {
			return store.OrgDHCPLease{}, ErrConflict
		}
	}
	expiresAt := now.Add(time.Duration(leaseSeconds) * time.Second)
	claimed, err := s.store.ClaimOrgDHCPLease(ctx, store.OrgDHCPLease{
		OrgID: orgID, ScopeID: scopeID, ReservationID: reservationID,
		ClientIdentifier: clientIdentifier, Address: address.String(), Hostname: hostname, State: state,
		StartsAt: now, ExpiresAt: &expiresAt,
	}, now)
	if err != nil {
		return store.OrgDHCPLease{}, mapStoreErr(err)
	}
	if claimed.OrgID != orgID || claimed.ScopeID != scopeID || claimed.ClientIdentifier != clientIdentifier || claimed.Address != address.String() || !orgDHCPClaimStateMatches(state, claimed.State) {
		return store.OrgDHCPLease{}, errors.New("service: DHCP store returned an invalid requested-address claim")
	}
	return claimed, nil
}

func orgDHCPClaimStateMatches(requested, actual string) bool {
	if requested == actual {
		return true
	}
	return requested == "offered" && (actual == "active" || actual == "renewing" || actual == "rebinding")
}

func (s *Service) orgDHCPReservationsForAllocation(ctx context.Context, orgID, scopeID int64) ([]store.OrgDHCPReservation, error) {
	var result []store.OrgDHCPReservation
	for offset := 0; ; offset += orgDHCPAllocationPageSize {
		page, total, err := s.store.ListOrgDHCPReservations(ctx, orgID, scopeID, orgDHCPAllocationPageSize, offset)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		result = append(result, page...)
		if offset+len(page) >= total || len(page) == 0 {
			return result, nil
		}
	}
}

func (s *Service) orgDHCPLeasesForAllocation(ctx context.Context, orgID, scopeID int64) ([]store.OrgDHCPLease, error) {
	var result []store.OrgDHCPLease
	for _, state := range []string{"offered", "active", "renewing", "rebinding", "declined"} {
		for offset := 0; ; offset += orgDHCPAllocationPageSize {
			page, total, err := s.store.ListOrgDHCPLeases(ctx, orgID, scopeID, state, orgDHCPAllocationPageSize, offset)
			if err != nil {
				return nil, mapStoreErr(err)
			}
			result = append(result, page...)
			if offset+len(page) >= total || len(page) == 0 {
				break
			}
		}
	}
	return result, nil
}

func filterAddresses(addresses []netip.Addr, start, end netip.Addr) []netip.Addr {
	filtered := addresses[:0]
	for _, address := range addresses {
		if address.Compare(start) >= 0 && address.Compare(end) <= 0 {
			filtered = append(filtered, address)
		}
	}
	return filtered
}
