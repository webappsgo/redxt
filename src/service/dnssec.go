package service

import (
	"context"
	"fmt"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// DNSSECKeys returns public key metadata for a zone visible to the caller.
func (s *Service) DNSSECKeys(ctx context.Context, orgID, actorID, zoneID int64) ([]model.DNSSECKey, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	if _, err := s.store.ZoneByID(ctx, orgID, zoneID); err != nil {
		return nil, mapStoreErr(err)
	}
	keys, err := s.store.DNSSECKeysByZone(ctx, zoneID)
	return keys, mapStoreErr(err)
}

// DNSSECKeysPage returns one bounded page of public key metadata for a visible zone.
func (s *Service) DNSSECKeysPage(ctx context.Context, orgID, actorID, zoneID int64, limit, offset int) ([]model.DNSSECKey, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	if _, err := s.store.ZoneByID(ctx, orgID, zoneID); err != nil {
		return nil, 0, mapStoreErr(err)
	}
	keys, total, err := s.store.DNSSECKeysByZonePage(ctx, zoneID, limit, offset)
	return keys, total, mapStoreErr(err)
}

// GenerateDNSSECKey creates a DNSSEC signing key for a zone. Private
// material is encrypted before it reaches the store.
func (s *Service) GenerateDNSSECKey(ctx context.Context, orgID, actorID, zoneID int64, role string, algorithm uint8) (model.DNSSECKey, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.DNSSECKey{}, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.DNSSECKey{}, mapStoreErr(err)
	}
	return s.generateDNSSECKey(ctx, orgID, actorID, zone, role, algorithm, "active", store.EventDNSSECKeyCreated, 0)
}

func (s *Service) ensureDefaultDNSSECKey(ctx context.Context, orgID, actorID int64, zone model.Zone) error {
	if !zone.DNSSECEnabled || zone.Kind != "primary" {
		return nil
	}
	keys, err := s.store.DNSSECKeysByZone(ctx, zone.ID)
	if err != nil {
		return mapStoreErr(err)
	}
	activeKSK, activeZSK, activeCSK := false, false, false
	for _, key := range keys {
		if key.State != "active" {
			continue
		}
		switch key.Role {
		case "ksk":
			activeKSK = true
		case "zsk":
			activeZSK = true
		case "csk":
			activeCSK = true
		}
	}
	if activeCSK || (activeKSK && activeZSK) {
		return nil
	}
	zone.Status = "active"
	_, err = s.generateDNSSECKey(ctx, orgID, actorID, zone, "csk", mdns.ECDSAP256SHA256, "active", store.EventDNSSECKeyCreated, 0)
	return err
}

// RotateDNSSECKey creates a prepublished replacement while leaving the
// selected active key in service until the rollover is completed.
func (s *Service) RotateDNSSECKey(ctx context.Context, orgID, actorID, zoneID, keyID int64) (DNSSECKeyRotation, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return DNSSECKeyRotation{}, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return DNSSECKeyRotation{}, mapStoreErr(err)
	}
	keys, err := s.store.DNSSECKeysByZone(ctx, zoneID)
	if err != nil {
		return DNSSECKeyRotation{}, mapStoreErr(err)
	}
	var current model.DNSSECKey
	for _, key := range keys {
		if key.ID == keyID {
			current = key
			break
		}
	}
	if current.ID == 0 {
		return DNSSECKeyRotation{}, ErrNotFound
	}
	if current.State != "active" {
		return DNSSECKeyRotation{}, validationError("only an active DNSSEC key can be rotated")
	}
	for _, key := range keys {
		if key.State == "published" && key.Role == current.Role {
			return DNSSECKeyRotation{}, ErrConflict
		}
		if key.PreviousKeyID == current.ID && key.State != "retired" && key.State != "revoked" {
			return DNSSECKeyRotation{}, ErrConflict
		}
	}
	key, err := s.generateDNSSECKey(ctx, orgID, actorID, zone, current.Role, current.Algorithm, "published", store.EventDNSSECKeyRotationStarted, current.ID)
	if err != nil {
		return DNSSECKeyRotation{}, err
	}
	dnskey := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
		Flags: key.Flags, Protocol: 3, Algorithm: key.Algorithm, PublicKey: key.PublicKey,
	}
	dsRecord := ""
	if key.Role == "ksk" || key.Role == "csk" {
		if ds := dnskey.ToDS(2); ds != nil {
			dsRecord = ds.String()
		}
	}
	return DNSSECKeyRotation{PreviousKeyID: current.ID, Key: key, Status: "pending", DSRecord: dsRecord}, nil
}

// DNSSECKeyRotation describes the replacement key and its current rollout state.
type DNSSECKeyRotation struct {
	PreviousKeyID int64           `json:"previous_key_id"`
	Key           model.DNSSECKey `json:"key"`
	Status        string          `json:"status"`
	DSRecord      string          `json:"ds_record"`
}

func (s *Service) generateDNSSECKey(ctx context.Context, orgID, actorID int64, zone model.Zone, role string, algorithm uint8, state, event string, previousKeyID int64) (model.DNSSECKey, error) {
	if !zone.DNSSECEnabled || zone.Status != "active" {
		return model.DNSSECKey{}, validationError("DNSSEC keys require an active DNSSEC-enabled zone")
	}
	if s.cipher == nil {
		return model.DNSSECKey{}, fmt.Errorf("service: encryption cipher is required for DNSSEC keys")
	}
	flags := uint16(mdns.ZONE)
	switch role {
	case "ksk":
		flags |= mdns.SEP
	case "zsk":
	case "csk":
		flags |= mdns.SEP
	default:
		return model.DNSSECKey{}, validationError("DNSSEC key role must be ksk, zsk, or csk")
	}
	bits := 0
	switch algorithm {
	case mdns.ECDSAP256SHA256:
		bits = 256
	case mdns.ECDSAP384SHA384:
		bits = 384
	case mdns.ED25519:
		bits = 256
	default:
		return model.DNSSECKey{}, validationError("DNSSEC algorithm must be ECDSA P-256, ECDSA P-384, or Ed25519")
	}
	key := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
		Flags: flags, Protocol: 3, Algorithm: algorithm,
	}
	private, err := key.Generate(bits)
	if err != nil {
		return model.DNSSECKey{}, fmt.Errorf("service: generate DNSSEC key: %w", err)
	}
	privateText := key.PrivateKeyString(private)
	encrypted, err := s.cipher.EncryptString(privateText)
	if err != nil {
		return model.DNSSECKey{}, fmt.Errorf("service: encrypt DNSSEC key: %w", err)
	}
	stored, err := s.store.CreateDNSSECKey(ctx, model.DNSSECKey{
		ZoneID: zone.ID, PreviousKeyID: previousKeyID, Role: role, Algorithm: key.Algorithm, KeyTag: key.KeyTag(),
		Flags: key.Flags, PublicKey: key.PublicKey, PrivateKeyEncrypted: encrypted,
		KeyVersion: s.cipher.Current().Version(), State: state,
	}, model.AuditEntry{
		SubjectID: orgID, Event: event,
		ActorType: model.ActorUser, ActorID: actorID,
		Details: encodeDetails(map[string]any{"zone_id": zone.ID, "role": role, "algorithm": algorithm, "key_tag": key.KeyTag(), "previous_key_id": previousKeyID}),
	})
	return stored, mapStoreErr(err)
}
