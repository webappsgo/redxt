package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"unicode"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// OrgBootProfileInput describes a profile backed by an instance-published asset.
type OrgBootProfileInput struct {
	Name          string          `json:"name"`
	AssetID       int64           `json:"asset_id"`
	Architecture  string          `json:"architecture"`
	Firmware      string          `json:"firmware"`
	BootSelection json.RawMessage `json:"boot_selection"`
	AccessPolicy  json.RawMessage `json:"access_policy"`
}

// OrgBootProfilePatch contains profile fields that may be replaced.
type OrgBootProfilePatch struct {
	Name          *string         `json:"name"`
	AssetID       *int64          `json:"asset_id"`
	Architecture  *string         `json:"architecture"`
	Firmware      *string         `json:"firmware"`
	BootSelection json.RawMessage `json:"boot_selection"`
	AccessPolicy  json.RawMessage `json:"access_policy"`
}

// ListOrgBootProfiles lists enabled profiles after verifying organization membership.
func (s *Service) ListOrgBootProfiles(ctx context.Context, orgID, actorID int64, limit, offset int) ([]store.OrgBootProfile, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	limit, offset, err := normalizeOrgDHCPPaging(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	items, total, err := s.store.ListOrgBootProfiles(ctx, orgID, limit, offset)
	return items, total, mapStoreErr(err)
}

// OrgBootProfile reads one profile after verifying organization membership.
func (s *Service) OrgBootProfile(ctx context.Context, orgID, actorID, profileID int64) (store.OrgBootProfile, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgBootProfile{}, err
	}
	item, err := s.store.OrgBootProfile(ctx, orgID, profileID)
	return item, mapStoreErr(err)
}

// BootProfileForHTTPDelivery resolves an enabled public profile and applies
// its HTTP(S) source CIDR policy. An empty policy object permits any source;
// an explicit empty CIDR list denies all sources.
func (s *Service) BootProfileForHTTPDelivery(ctx context.Context, profileID int64, sourceIP net.IP) (store.OrgBootProfile, error) {
	if s == nil || s.store == nil || sourceIP == nil {
		return store.OrgBootProfile{}, ErrNotFound
	}
	profile, err := s.store.OrgBootProfileForDelivery(ctx, profileID)
	if err != nil {
		return store.OrgBootProfile{}, mapStoreErr(err)
	}
	allowed, err := bootProfileSourceAllowed(profile.AccessPolicy, sourceIP)
	if err != nil || !allowed {
		return store.OrgBootProfile{}, ErrNotFound
	}
	return profile, nil
}

func bootProfileSourceAllowed(raw json.RawMessage, sourceIP net.IP) (bool, error) {
	var policy struct {
		CIDRs []string `json:"cidrs"`
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return false, err
	}
	if len(policy.CIDRs) > 128 {
		return false, validationError("CIDR list is too large")
	}
	if len(policy.CIDRs) == 0 {
		trimmed := bytes.TrimSpace(raw)
		if string(trimmed) == `{}` {
			return true, nil
		}
		return false, nil
	}
	for _, value := range policy.CIDRs {
		value = strings.TrimSpace(value)
		if ip := net.ParseIP(value); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
				ip = ip.To4()
			}
			if (&net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}).Contains(sourceIP) {
				return true, nil
			}
			continue
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return false, err
		}
		if network.Contains(sourceIP) {
			return true, nil
		}
	}
	return false, nil
}

// CreateOrgBootProfile creates a validated profile for an organization administrator.
func (s *Service) CreateOrgBootProfile(ctx context.Context, orgID, actorID int64, input OrgBootProfileInput) (store.OrgBootProfile, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgBootProfile{}, err
	}
	item := store.OrgBootProfile{OrgID: orgID, Name: strings.TrimSpace(input.Name), AssetID: input.AssetID,
		Architecture: input.Architecture, Firmware: input.Firmware, BootSelection: input.BootSelection, AccessPolicy: input.AccessPolicy}
	if err := validateOrgBootProfile(item); err != nil {
		return store.OrgBootProfile{}, err
	}
	created, err := s.store.CreateOrgBootProfile(ctx, item)
	if err != nil {
		return store.OrgBootProfile{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.boot_profile.created", model.ActorUser, actorID, created.ID, map[string]any{"asset_id": created.AssetID, "architecture": created.Architecture, "firmware": created.Firmware})
	return created, nil
}

// UpdateOrgBootProfile changes profile selections after checking organization permissions.
func (s *Service) UpdateOrgBootProfile(ctx context.Context, orgID, actorID, profileID int64, patch OrgBootProfilePatch) (store.OrgBootProfile, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgBootProfile{}, err
	}
	item, err := s.store.OrgBootProfile(ctx, orgID, profileID)
	if err != nil {
		return store.OrgBootProfile{}, mapStoreErr(err)
	}
	if patch.Name != nil {
		item.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.AssetID != nil {
		item.AssetID = *patch.AssetID
	}
	if patch.Architecture != nil {
		item.Architecture = *patch.Architecture
	}
	if patch.Firmware != nil {
		item.Firmware = *patch.Firmware
	}
	if len(patch.BootSelection) > 0 {
		item.BootSelection = patch.BootSelection
	}
	if len(patch.AccessPolicy) > 0 {
		item.AccessPolicy = patch.AccessPolicy
	}
	if err := validateOrgBootProfile(item); err != nil {
		return store.OrgBootProfile{}, err
	}
	if err := s.store.UpdateOrgBootProfile(ctx, item); err != nil {
		return store.OrgBootProfile{}, mapStoreErr(err)
	}
	updated, err := s.store.OrgBootProfile(ctx, orgID, profileID)
	if err != nil {
		return store.OrgBootProfile{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.boot_profile.updated", model.ActorUser, actorID, updated.ID, map[string]any{"asset_id": updated.AssetID, "architecture": updated.Architecture, "firmware": updated.Firmware})
	return updated, nil
}

// DeleteOrgBootProfile removes a profile only when no DHCP scope references it.
func (s *Service) DeleteOrgBootProfile(ctx context.Context, orgID, actorID, profileID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return err
	}
	if _, err := s.store.OrgBootProfile(ctx, orgID, profileID); err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteOrgBootProfile(ctx, orgID, profileID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.boot_profile.deleted", model.ActorUser, actorID, profileID, nil)
	return nil
}

func validateOrgBootProfile(item store.OrgBootProfile) error {
	name := strings.TrimSpace(item.Name)
	if item.OrgID < 1 || item.AssetID < 1 || name == "" || len(name) > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return validationError("profile name and published asset are required")
	}
	if item.Architecture != "x86" && item.Architecture != "amd64" && item.Architecture != "arm" && item.Architecture != "arm64" {
		return validationError("unsupported boot architecture")
	}
	if item.Firmware != "bios" && item.Firmware != "uefi" {
		return validationError("firmware must be bios or uefi")
	}
	if (item.Architecture == "arm" || item.Architecture == "arm64") && item.Firmware == "bios" {
		return validationError("ARM boot profiles require UEFI firmware")
	}
	for _, value := range []json.RawMessage{item.BootSelection, item.AccessPolicy} {
		if len(value) == 0 {
			continue
		}
		if len(value) > maxOrgDHCPJSONBytes || !json.Valid(value) || !bytes.HasPrefix(bytes.TrimSpace(value), []byte("{")) {
			return validationError("boot selection and access policy must be bounded JSON objects")
		}
	}
	if err := validateOrgPXEBootSelection(item.BootSelection); err != nil {
		return validationError("boot selection path must be a safe relative file path")
	}
	if err := validateBootProfileAccessPolicy(item.AccessPolicy); err != nil {
		return validationError("HTTP(S) access policy must be an object with valid CIDRs")
	}
	return nil
}

func validateBootProfileAccessPolicy(raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == `{}` {
		return nil
	}
	var policy struct {
		CIDRs []string `json:"cidrs"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return err
	}
	if policy.CIDRs == nil || len(policy.CIDRs) > 128 {
		return validationError("CIDR list is missing or too large")
	}
	for _, value := range policy.CIDRs {
		value = strings.TrimSpace(value)
		if net.ParseIP(value) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(value); err != nil {
			return err
		}
	}
	return nil
}
