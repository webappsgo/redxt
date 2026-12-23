package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

const (
	maxOrgDHCPJSONBytes             = 64 << 10
	maxOrgDHCPPageSize              = 250
	maxOrgDHCPOffset                = 1_000_000
	maxOrgDHCPClientIdentifierBytes = 514
)

const maxOrgDHCPRelayAssignments = 256

var orgDHCPSiteIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// OrgDHCPScopeInput describes one organization-owned DHCPv4/v6 scope.
type OrgDHCPScopeInput struct {
	Family            string          `json:"family"`
	Subnet            string          `json:"subnet"`
	PoolStart         string          `json:"pool_start"`
	PoolEnd           string          `json:"pool_end"`
	ServerAssignments json.RawMessage `json:"server_assignments"`
	Relay             json.RawMessage `json:"relay"`
	ClientOptions     json.RawMessage `json:"client_options"`
	DNSUpdatePolicy   json.RawMessage `json:"dns_update_policy"`
	BootProfileID     *int64          `json:"boot_profile_id"`
	Enabled           *bool           `json:"enabled"`
}

// OrgDHCPScopePatch contains scope fields that may be replaced by PATCH.
type OrgDHCPScopePatch struct {
	Family            *string         `json:"family"`
	Subnet            *string         `json:"subnet"`
	PoolStart         *string         `json:"pool_start"`
	PoolEnd           *string         `json:"pool_end"`
	ServerAssignments json.RawMessage `json:"server_assignments"`
	Relay             json.RawMessage `json:"relay"`
	ClientOptions     json.RawMessage `json:"client_options"`
	DNSUpdatePolicy   json.RawMessage `json:"dns_update_policy"`
	BootProfileID     *int64          `json:"boot_profile_id"`
	Enabled           *bool           `json:"enabled"`
}

// OrgDHCPReservationInput describes a fixed client-to-address assignment.
type OrgDHCPReservationInput struct {
	ClientIdentifier string          `json:"client_identifier"`
	Address          string          `json:"address"`
	Settings         json.RawMessage `json:"settings"`
	Enabled          *bool           `json:"enabled"`
}

// OrgDHCPReservationPatch contains reservation fields that may be replaced.
type OrgDHCPReservationPatch struct {
	ClientIdentifier *string         `json:"client_identifier"`
	Address          *string         `json:"address"`
	Settings         json.RawMessage `json:"settings"`
	Enabled          *bool           `json:"enabled"`
}

// ListOrgDHCPScope lists scopes after verifying organization membership.
func (s *Service) ListOrgDHCPScope(ctx context.Context, orgID, actorID int64, limit, offset int) ([]store.OrgDHCPScope, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	limit, offset, err := normalizeOrgDHCPPaging(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	items, total, err := s.store.ListOrgDHCPScope(ctx, orgID, limit, offset)
	return items, total, mapStoreErr(err)
}

// OrgDHCPScope reads one scope only after checking organization membership.
func (s *Service) OrgDHCPScope(ctx context.Context, orgID, actorID, scopeID int64) (store.OrgDHCPScope, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgDHCPScope{}, err
	}
	item, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	return item, mapStoreErr(err)
}

// CreateOrgDHCPScope creates a validated scope for an organization Admin or Owner.
func (s *Service) CreateOrgDHCPScope(ctx context.Context, orgID, actorID int64, in OrgDHCPScopeInput) (store.OrgDHCPScope, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDHCPScope{}, err
	}
	item, err := normalizeOrgDHCPScope(orgID, in)
	if err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.validateOrgDHCPScopeDNSUpdatePolicy(ctx, &item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.validateOrgDHCPScopeRelayAssignments(ctx, item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.validateOrgScopeBootProfile(ctx, item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	created, err := s.store.CreateOrgDHCPScope(ctx, item)
	if err != nil {
		return store.OrgDHCPScope{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dhcp_scope.created", model.ActorUser, actorID, created.ID, map[string]any{"family": created.Family, "subnet": created.Subnet})
	return created, nil
}

// UpdateOrgDHCPScope changes a scope after checking organization ownership and role.
func (s *Service) UpdateOrgDHCPScope(ctx context.Context, orgID, actorID, scopeID int64, patch OrgDHCPScopePatch) (store.OrgDHCPScope, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDHCPScope{}, err
	}
	item, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPScope{}, mapStoreErr(err)
	}
	if patch.Family != nil {
		item.Family = strings.ToLower(strings.TrimSpace(*patch.Family))
	}
	if patch.Subnet != nil {
		item.Subnet = strings.TrimSpace(*patch.Subnet)
	}
	if patch.PoolStart != nil {
		item.PoolStart = strings.TrimSpace(*patch.PoolStart)
	}
	if patch.PoolEnd != nil {
		item.PoolEnd = strings.TrimSpace(*patch.PoolEnd)
	}
	if patch.ServerAssignments != nil {
		item.ServerAssignments = append(json.RawMessage(nil), patch.ServerAssignments...)
	}
	if patch.Relay != nil {
		item.Relay = append(json.RawMessage(nil), patch.Relay...)
	}
	if patch.ClientOptions != nil {
		item.ClientOptions = append(json.RawMessage(nil), patch.ClientOptions...)
	}
	if patch.DNSUpdatePolicy != nil {
		item.DNSUpdatePolicy = append(json.RawMessage(nil), patch.DNSUpdatePolicy...)
	}
	if patch.BootProfileID != nil {
		profileID := *patch.BootProfileID
		item.BootProfileID = &profileID
	}
	if patch.Enabled != nil {
		item.Enabled = *patch.Enabled
	}
	if err := validateOrgDHCPScope(item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.validateOrgDHCPScopeDNSUpdatePolicy(ctx, &item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.validateOrgDHCPScopeRelayAssignments(ctx, item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.validateOrgScopeBootProfile(ctx, item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	if err := s.store.UpdateOrgDHCPScope(ctx, item); err != nil {
		return store.OrgDHCPScope{}, mapStoreErr(err)
	}
	updated, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPScope{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dhcp_scope.updated", model.ActorUser, actorID, updated.ID, map[string]any{"family": updated.Family, "subnet": updated.Subnet})
	return updated, nil
}

// DeleteOrgDHCPScope removes an organization scope after checking role and ownership.
func (s *Service) DeleteOrgDHCPScope(ctx context.Context, orgID, actorID, scopeID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return err
	}
	item, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return mapStoreErr(err)
	}
	for _, state := range []string{"offered", "active", "renewing", "rebinding"} {
		_, total, leaseErr := s.store.ListOrgDHCPLeases(ctx, orgID, scopeID, state, 1, 0)
		if leaseErr != nil {
			return mapStoreErr(leaseErr)
		}
		if total > 0 {
			return ErrConflict
		}
	}
	if err := s.store.DeleteOrgDHCPScope(ctx, orgID, scopeID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dhcp_scope.deleted", model.ActorUser, actorID, scopeID, map[string]any{"family": item.Family, "subnet": item.Subnet})
	return nil
}

// ListOrgDHCPReservations lists reservations within one organization-owned scope.
func (s *Service) ListOrgDHCPReservations(ctx context.Context, orgID, actorID, scopeID int64, limit, offset int) ([]store.OrgDHCPReservation, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	limit, offset, err := normalizeOrgDHCPPaging(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	if _, err := s.store.OrgDHCPScope(ctx, orgID, scopeID); err != nil {
		return nil, 0, mapStoreErr(err)
	}
	items, total, err := s.store.ListOrgDHCPReservations(ctx, orgID, scopeID, limit, offset)
	return items, total, mapStoreErr(err)
}

// OrgDHCPReservation reads one reservation within an organization-owned scope.
func (s *Service) OrgDHCPReservation(ctx context.Context, orgID, actorID, scopeID, reservationID int64) (store.OrgDHCPReservation, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgDHCPReservation{}, err
	}
	item, err := s.store.OrgDHCPReservation(ctx, orgID, scopeID, reservationID)
	return item, mapStoreErr(err)
}

// CreateOrgDHCPReservation creates a reservation in an organization scope.
func (s *Service) CreateOrgDHCPReservation(ctx context.Context, orgID, actorID, scopeID int64, in OrgDHCPReservationInput) (store.OrgDHCPReservation, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDHCPReservation{}, err
	}
	scope, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPReservation{}, mapStoreErr(err)
	}
	item, err := normalizeOrgDHCPReservation(scope, in)
	if err != nil {
		return store.OrgDHCPReservation{}, err
	}
	created, err := s.store.CreateOrgDHCPReservation(ctx, item)
	if err != nil {
		return store.OrgDHCPReservation{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dhcp_reservation.created", model.ActorUser, actorID, created.ID, map[string]any{"scope_id": scope.ID})
	return created, nil
}

// UpdateOrgDHCPReservation changes an existing reservation within its scope.
func (s *Service) UpdateOrgDHCPReservation(ctx context.Context, orgID, actorID, scopeID, reservationID int64, patch OrgDHCPReservationPatch) (store.OrgDHCPReservation, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDHCPReservation{}, err
	}
	scope, err := s.store.OrgDHCPScope(ctx, orgID, scopeID)
	if err != nil {
		return store.OrgDHCPReservation{}, mapStoreErr(err)
	}
	item, err := s.store.OrgDHCPReservation(ctx, orgID, scopeID, reservationID)
	if err != nil {
		return store.OrgDHCPReservation{}, mapStoreErr(err)
	}
	if patch.ClientIdentifier != nil {
		item.ClientIdentifier = strings.TrimSpace(*patch.ClientIdentifier)
	}
	if patch.Address != nil {
		item.Address = strings.TrimSpace(*patch.Address)
	}
	if patch.Settings != nil {
		item.Settings = append(json.RawMessage(nil), patch.Settings...)
	}
	if patch.Enabled != nil {
		item.Enabled = *patch.Enabled
	}
	if err := validateOrgDHCPReservation(scope, item); err != nil {
		return store.OrgDHCPReservation{}, err
	}
	if err := s.store.UpdateOrgDHCPReservation(ctx, item); err != nil {
		return store.OrgDHCPReservation{}, mapStoreErr(err)
	}
	updated, err := s.store.OrgDHCPReservation(ctx, orgID, scopeID, reservationID)
	if err != nil {
		return store.OrgDHCPReservation{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dhcp_reservation.updated", model.ActorUser, actorID, updated.ID, map[string]any{"scope_id": scope.ID})
	return updated, nil
}

// DeleteOrgDHCPReservation removes a reservation after checking its scope and role.
func (s *Service) DeleteOrgDHCPReservation(ctx context.Context, orgID, actorID, scopeID, reservationID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return err
	}
	item, err := s.store.OrgDHCPReservation(ctx, orgID, scopeID, reservationID)
	if err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteOrgDHCPReservation(ctx, orgID, scopeID, reservationID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dhcp_reservation.deleted", model.ActorUser, actorID, reservationID, map[string]any{"scope_id": item.ScopeID})
	return nil
}

// ListOrgDHCPLeases lists only an organization's leases with bounded filters.
func (s *Service) ListOrgDHCPLeases(ctx context.Context, orgID, actorID, scopeID int64, state string, limit, offset int) ([]store.OrgDHCPLease, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	limit, offset, err := normalizeOrgDHCPPaging(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	if scopeID < 0 {
		return nil, 0, validationError("scope_id must be positive when specified")
	}
	state = strings.ToLower(strings.TrimSpace(state))
	if state != "" && !validOrgDHCPLeaseState(state) {
		return nil, 0, validationError("state is not a supported DHCP lease state")
	}
	if scopeID > 0 {
		if _, err := s.store.OrgDHCPScope(ctx, orgID, scopeID); err != nil {
			return nil, 0, mapStoreErr(err)
		}
	}
	items, total, err := s.store.ListOrgDHCPLeases(ctx, orgID, scopeID, state, limit, offset)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	for _, item := range items {
		if item.OrgID != orgID {
			return nil, 0, fmt.Errorf("service: DHCP lease store returned a record outside the requested organization")
		}
		scope, scopeErr := s.store.OrgDHCPScope(ctx, orgID, item.ScopeID)
		if scopeErr != nil {
			return nil, 0, mapStoreErr(scopeErr)
		}
		if err := validateOrgDHCPLease(scope, item); err != nil {
			return nil, 0, fmt.Errorf("service: DHCP lease store returned invalid data")
		}
	}
	return items, total, nil
}

// ValidateOrgDHCPLease validates trusted DHCP-runtime lease writes before persistence.
func (s *Service) ValidateOrgDHCPLease(ctx context.Context, item store.OrgDHCPLease) error {
	if item.OrgID < 1 || item.ScopeID < 1 {
		return validationError("lease organization and scope are required")
	}
	scope, err := s.store.OrgDHCPScope(ctx, item.OrgID, item.ScopeID)
	if err != nil {
		return mapStoreErr(err)
	}
	return validateOrgDHCPLease(scope, item)
}

// ReleaseOrgDHCPLease releases a lease belonging to the requested organization.
func (s *Service) ReleaseOrgDHCPLease(ctx context.Context, orgID, actorID, leaseID int64) (store.OrgDHCPLease, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDHCPLease{}, err
	}
	item, err := s.store.ReleaseOrgDHCPLease(ctx, orgID, leaseID)
	if err != nil {
		return store.OrgDHCPLease{}, mapStoreErr(err)
	}
	if item.OrgID != orgID || item.State != "released" {
		return store.OrgDHCPLease{}, fmt.Errorf("service: DHCP lease store returned an invalid release result")
	}
	if err := s.ValidateOrgDHCPLease(ctx, item); err != nil {
		return store.OrgDHCPLease{}, fmt.Errorf("service: DHCP lease store returned an invalid release result")
	}
	s.audit(ctx, orgID, "org.dhcp_lease.released", model.ActorUser, actorID, item.ID, map[string]any{"scope_id": item.ScopeID})
	return item, nil
}

func normalizeOrgDHCPScope(orgID int64, in OrgDHCPScopeInput) (store.OrgDHCPScope, error) {
	serverAssignments, err := normalizedJSONArray(in.ServerAssignments)
	if err != nil {
		return store.OrgDHCPScope{}, validationError("server_assignments must be a JSON array no larger than 64 KiB")
	}
	relay, err := normalizedJSONObject(in.Relay)
	if err != nil {
		return store.OrgDHCPScope{}, validationError("relay must be a JSON object no larger than 64 KiB")
	}
	options, err := normalizedJSONObject(in.ClientOptions)
	if err != nil {
		return store.OrgDHCPScope{}, validationError("client_options must be a JSON object no larger than 64 KiB")
	}
	policy, err := normalizedJSONObject(in.DNSUpdatePolicy)
	if err != nil {
		return store.OrgDHCPScope{}, validationError("dns_update_policy must be a JSON object no larger than 64 KiB")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	item := store.OrgDHCPScope{
		OrgID: orgID, Family: strings.ToLower(strings.TrimSpace(in.Family)),
		Subnet: strings.TrimSpace(in.Subnet), PoolStart: strings.TrimSpace(in.PoolStart), PoolEnd: strings.TrimSpace(in.PoolEnd),
		ServerAssignments: serverAssignments, Relay: relay, ClientOptions: options, DNSUpdatePolicy: policy,
		BootProfileID: cloneInt64(in.BootProfileID), Enabled: enabled,
	}
	if err := validateOrgDHCPScope(item); err != nil {
		return store.OrgDHCPScope{}, err
	}
	return item, nil
}

func (s *Service) validateOrgScopeBootProfile(ctx context.Context, item store.OrgDHCPScope) error {
	if item.BootProfileID == nil {
		return nil
	}
	profile, err := s.store.OrgBootProfile(ctx, item.OrgID, *item.BootProfileID)
	if err != nil {
		return mapStoreErr(err)
	}
	if _, ok := OrgPXEBootPath(profile); !ok {
		return validationError("DHCP boot profiles require a safe boot_selection.path")
	}
	return nil
}

func validateOrgDHCPScope(item store.OrgDHCPScope) error {
	if item.OrgID < 1 {
		return validationError("organization is required")
	}
	if item.Family != "ipv4" && item.Family != "ipv6" {
		return validationError("family must be ipv4 or ipv6")
	}
	prefix, err := netip.ParsePrefix(item.Subnet)
	if err != nil || prefix != prefix.Masked() || (item.Family == "ipv4" && !prefix.Addr().Is4()) || (item.Family == "ipv6" && (!prefix.Addr().Is6() || prefix.Addr().Is4In6())) {
		return validationError("subnet must be a canonical CIDR matching the selected address family")
	}
	start, err := netip.ParseAddr(item.PoolStart)
	if err != nil || !sameDHCPAddressFamily(item.Family, start) || !prefix.Contains(start) {
		return validationError("pool_start must be an address in the selected subnet")
	}
	end, err := netip.ParseAddr(item.PoolEnd)
	if err != nil || !sameDHCPAddressFamily(item.Family, end) || !prefix.Contains(end) {
		return validationError("pool_end must be an address in the selected subnet")
	}
	if start.Compare(end) > 0 {
		return validationError("pool_start must not exceed pool_end")
	}
	if !usableDHCPScopeAddress(prefix, start) || !usableDHCPScopeAddress(prefix, end) {
		return validationError("the pool cannot include the subnet or IPv4 broadcast address")
	}
	if !validJSONArray(item.ServerAssignments) || !validJSONObject(item.Relay) || !validJSONObject(item.ClientOptions) || !validJSONObject(item.DNSUpdatePolicy) {
		return validationError("server_assignments must be a JSON array; relay, client_options, and dns_update_policy must be JSON objects")
	}
	if err := validateOrgDHCPClientOptions(item.ClientOptions, item.Family); err != nil {
		return err
	}
	if err := validateOrgDHCPServerAssignments(item.ServerAssignments, item.Family, prefix); err != nil {
		return err
	}
	if err := validateOrgDHCPRelayAssignments(item.Relay); err != nil {
		return err
	}
	if item.BootProfileID != nil && *item.BootProfileID < 1 {
		return validationError("boot_profile_id must be positive")
	}
	return nil
}

type orgDHCPServerAssignment struct {
	NodeID        string `json:"node_id"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
	ServerAddress string `json:"server_address"`
}

func validateOrgDHCPServerAssignments(raw json.RawMessage, family string, subnet netip.Prefix) error {
	if len(raw) == 0 {
		return nil
	}
	var encoded []json.RawMessage
	if err := json.Unmarshal(raw, &encoded); err != nil || encoded == nil || len(encoded) > maxOrgDHCPRelayAssignments {
		return validationError("server_assignments must be an array of at most 256 assignments")
	}
	seen := make(map[string]struct{}, len(encoded))
	for _, entry := range encoded {
		var assignment orgDHCPServerAssignment
		decoder := json.NewDecoder(bytes.NewReader(entry))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&assignment); err != nil || !validOrgDHCPNodeID(assignment.NodeID) ||
			!orgDHCPSiteIDPattern.MatchString(assignment.SiteID) || strings.TrimSpace(assignment.InterfaceName) != assignment.InterfaceName ||
			assignment.InterfaceName == "" || len(assignment.InterfaceName) > 255 || hasControlCharacter(assignment.InterfaceName) {
			return validationError("server assignment requires node_id, site_id, interface_name, and server_address")
		}
		address, err := netip.ParseAddr(assignment.ServerAddress)
		if err != nil || address.String() != assignment.ServerAddress || !address.IsGlobalUnicast() || address.IsLinkLocalUnicast() ||
			!sameDHCPAddressFamily(family, address) || !subnet.Contains(address) || !usableDHCPScopeAddress(subnet, address) {
			return validationError("server_address must be a canonical unicast address matching the scope family")
		}
		key := assignment.NodeID + "\x00" + assignment.SiteID + "\x00" + assignment.InterfaceName
		if _, exists := seen[key]; exists {
			return validationError("server assignments must be unique by node, site, and interface")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validOrgDHCPNodeID(value string) bool {
	if len(value) == 0 || len(value) > 63 || !isLowerAlphaNumeric(value[0]) || !isLowerAlphaNumeric(value[len(value)-1]) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isLowerAlphaNumeric(value[i]) && value[i] != '-' {
			return false
		}
	}
	return true
}

func isLowerAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

type orgDHCPRelayAssignment struct {
	AgentID       string `json:"agent_id"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
}

func validateOrgDHCPRelayAssignments(raw json.RawMessage) error {
	_, err := parseOrgDHCPRelayAssignments(raw)
	return err
}

func parseOrgDHCPRelayAssignments(raw json.RawMessage) ([]orgDHCPRelayAssignment, error) {
	var relay map[string]json.RawMessage
	if err := json.Unmarshal(raw, &relay); err != nil {
		return nil, validationError("relay must be a JSON object")
	}
	encoded, exists := relay["assignments"]
	if !exists {
		return nil, nil
	}
	var assignments []json.RawMessage
	if err := json.Unmarshal(encoded, &assignments); err != nil || assignments == nil || len(assignments) > maxOrgDHCPRelayAssignments {
		return nil, validationError("relay.assignments must be an array of at most 256 assignments")
	}
	seen := make(map[string]struct{}, len(assignments))
	result := make([]orgDHCPRelayAssignment, 0, len(assignments))
	for _, encodedAssignment := range assignments {
		var assignment orgDHCPRelayAssignment
		decoder := json.NewDecoder(bytes.NewReader(encodedAssignment))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&assignment); err != nil || assignment.AgentID == "" || len(assignment.AgentID) > 128 ||
			!orgDHCPSiteIDPattern.MatchString(assignment.SiteID) || strings.TrimSpace(assignment.InterfaceName) != assignment.InterfaceName ||
			len(assignment.InterfaceName) == 0 || len(assignment.InterfaceName) > 255 || hasControlCharacter(assignment.InterfaceName) {
			return nil, validationError("relay assignment requires agent_id, site_id, and interface_name")
		}
		key := assignment.AgentID + "\x00" + assignment.SiteID + "\x00" + assignment.InterfaceName
		if _, exists := seen[key]; exists {
			return nil, validationError("relay assignments must be unique by agent, site, and interface")
		}
		seen[key] = struct{}{}
		result = append(result, assignment)
	}
	return result, nil
}

func (s *Service) validateOrgDHCPScopeRelayAssignments(ctx context.Context, item store.OrgDHCPScope) error {
	assignments, err := parseOrgDHCPRelayAssignments(item.Relay)
	if err != nil || len(assignments) == 0 {
		return err
	}
	if s.serverDB == nil {
		return validationError("relay assignments require the agent registry")
	}
	org, err := s.store.OrgByID(ctx, item.OrgID)
	if err != nil {
		return mapStoreErr(err)
	}
	for _, assignment := range assignments {
		var agentScope, agentStatus string
		var ownerID sql.NullString
		err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(&agentScope, &ownerID, &agentStatus)
		}, `SELECT scope, owner_id, status FROM agents WHERE id = ?`, assignment.AgentID)
		if err != nil || !ownerID.Valid || agentStatus == "pending" || !relayAgentMatchesOrg(agentScope, ownerID.String, org) {
			return validationError("relay assignment agent must be registered to the scope owner")
		}
	}
	return nil
}

func relayAgentMatchesOrg(agentScope, agentOwnerID string, org model.Org) bool {
	switch agentScope {
	case "org":
		return agentOwnerID == strconv.FormatInt(org.ID, 10)
	case "user":
		return org.Personal && agentOwnerID == strconv.FormatInt(org.OwnerID, 10)
	default:
		return false
	}
}

func hasControlCharacter(value string) bool {
	for _, char := range value {
		if unicode.IsControl(char) {
			return true
		}
	}
	return false
}

func normalizeOrgDHCPReservation(scope store.OrgDHCPScope, in OrgDHCPReservationInput) (store.OrgDHCPReservation, error) {
	settings, err := normalizedJSONObject(in.Settings)
	if err != nil {
		return store.OrgDHCPReservation{}, validationError("settings must be a JSON object no larger than 64 KiB")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	item := store.OrgDHCPReservation{
		OrgID: scope.OrgID, ScopeID: scope.ID,
		ClientIdentifier: strings.TrimSpace(in.ClientIdentifier), Address: strings.TrimSpace(in.Address),
		Settings: settings, Enabled: enabled,
	}
	if err := validateOrgDHCPReservation(scope, item); err != nil {
		return store.OrgDHCPReservation{}, err
	}
	return item, nil
}

func validateOrgDHCPReservation(scope store.OrgDHCPScope, item store.OrgDHCPReservation) error {
	if item.OrgID != scope.OrgID || item.ScopeID != scope.ID || scope.ID < 1 {
		return validationError("reservation scope is invalid")
	}
	if len(item.ClientIdentifier) == 0 || len(item.ClientIdentifier) > maxOrgDHCPClientIdentifierBytes || strings.TrimSpace(item.ClientIdentifier) != item.ClientIdentifier {
		return validationError("client_identifier is required and must be at most 514 bytes")
	}
	for _, char := range item.ClientIdentifier {
		if char < 0x21 || char > 0x7e {
			return validationError("client_identifier must contain printable non-space ASCII characters")
		}
	}
	prefix, err := netip.ParsePrefix(scope.Subnet)
	if err != nil {
		return validationError("scope subnet is invalid")
	}
	address, err := netip.ParseAddr(item.Address)
	if err != nil || !sameDHCPAddressFamily(scope.Family, address) || !prefix.Contains(address) || !usableDHCPScopeAddress(prefix, address) {
		return validationError("address must be a usable address in the selected scope")
	}
	if !validJSONObject(item.Settings) {
		return validationError("settings must be a JSON object no larger than 64 KiB")
	}
	return nil
}

func normalizeOrgDHCPPaging(limit, offset int) (int, int, error) {
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > maxOrgDHCPPageSize {
		return 0, 0, validationError("limit must be between 1 and 250")
	}
	if offset < 0 || offset > maxOrgDHCPOffset {
		return 0, 0, validationError("offset must be between 0 and 1000000")
	}
	return limit, offset, nil
}

func normalizedJSONObject(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if !validJSONObject(raw) {
		return nil, validationError("value must be a JSON object")
	}
	return append(json.RawMessage(nil), bytes.TrimSpace(raw)...), nil
}

func normalizedJSONArray(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage(`[]`), nil
	}
	if len(raw) > maxOrgDHCPJSONBytes || !json.Valid(raw) {
		return nil, fmt.Errorf("service: invalid JSON array")
	}
	var value []json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, fmt.Errorf("service: invalid JSON array")
	}
	return append(json.RawMessage(nil), raw...), nil
}

func validJSONArray(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	_, err := normalizedJSONArray(raw)
	return err == nil
}

func validJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > maxOrgDHCPJSONBytes || trimmed[0] != '{' || !json.Valid(trimmed) {
		return false
	}
	var value map[string]json.RawMessage
	return json.Unmarshal(trimmed, &value) == nil && value != nil
}

func sameDHCPAddressFamily(family string, addr netip.Addr) bool {
	if !addr.IsValid() || addr.Is4In6() {
		return false
	}
	return (family == "ipv4" && addr.Is4()) || (family == "ipv6" && addr.Is6())
}

func usableDHCPScopeAddress(prefix netip.Prefix, addr netip.Addr) bool {
	if addr == prefix.Masked().Addr() {
		return false
	}
	if !addr.Is4() || prefix.Bits() > 30 {
		return true
	}
	network := prefix.Masked().Addr().As4()
	address := addr.As4()
	maskBits := uint32(prefix.Bits())
	mask := ^uint32(0) << (32 - maskBits)
	base := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
	broadcast := base | ^mask
	value := uint32(address[0])<<24 | uint32(address[1])<<16 | uint32(address[2])<<8 | uint32(address[3])
	return value != broadcast
}

func validOrgDHCPLeaseState(state string) bool {
	switch state {
	case "offered", "active", "renewing", "rebinding", "released", "expired", "declined":
		return true
	default:
		return false
	}
}

func validateOrgDHCPLease(scope store.OrgDHCPScope, item store.OrgDHCPLease) error {
	if item.OrgID != scope.OrgID || item.ScopeID != scope.ID || scope.ID < 1 {
		return validationError("lease scope is invalid")
	}
	if !validOrgDHCPLeaseState(item.State) {
		return validationError("state is not a supported DHCP lease state")
	}
	if len(item.ClientIdentifier) == 0 || len(item.ClientIdentifier) > maxOrgDHCPClientIdentifierBytes || strings.TrimSpace(item.ClientIdentifier) != item.ClientIdentifier {
		return validationError("client identifier must be present and at most 514 bytes")
	}
	for _, char := range item.ClientIdentifier {
		if char < 0x21 || char > 0x7e {
			return validationError("client identifier must contain printable non-space ASCII characters")
		}
	}
	prefix, err := netip.ParsePrefix(scope.Subnet)
	if err != nil {
		return validationError("scope subnet is invalid")
	}
	address, err := netip.ParseAddr(item.Address)
	if err != nil || !sameDHCPAddressFamily(scope.Family, address) || !prefix.Contains(address) || !usableDHCPScopeAddress(prefix, address) {
		return validationError("lease address must be usable in its scope")
	}
	if item.StartsAt.IsZero() || (item.ExpiresAt != nil && item.ExpiresAt.Before(item.StartsAt)) {
		return validationError("lease start and expiry times are invalid")
	}
	if item.ReservationID != nil && *item.ReservationID < 1 {
		return validationError("reservation_id must be positive")
	}
	return nil
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
