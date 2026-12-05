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
		ZoneID: zoneID, Role: role, Algorithm: key.Algorithm, KeyTag: key.KeyTag(),
		Flags: key.Flags, PublicKey: key.PublicKey, PrivateKeyEncrypted: encrypted,
		KeyVersion: s.cipher.Version(), State: "active",
	}, model.AuditEntry{
		SubjectID: orgID, Event: store.EventDNSSECKeyCreated,
		ActorType: model.ActorUser, ActorID: actorID,
		Details: encodeDetails(map[string]any{"zone_id": zoneID, "role": role, "algorithm": algorithm, "key_tag": key.KeyTag()}),
	})
	return stored, mapStoreErr(err)
}
