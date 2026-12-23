package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/net/idna"
)

// TSIGGrant is a scoped permission for one zone. ACME-only keys may name
// only _acme-challenge owners inside their granted zones.
type TSIGGrant struct {
	Zone    string   `json:"zone"`
	Actions []string `json:"actions"`
	Names   []string `json:"names,omitempty"`
	Types   []string `json:"types,omitempty"`
}

// TSIGKeyResult returns the secret only when it was just generated.
type TSIGKeyResult struct {
	Key    model.TSIGKey `json:"key"`
	Secret string        `json:"secret,omitempty"`
}

// TSIGKeys lists safe metadata for organization members.
func (s *Service) TSIGKeys(ctx context.Context, orgID, actorID int64) ([]model.TSIGKey, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	keys, err := s.store.ListTSIGKeys(ctx, orgID)
	return keys, mapStoreErr(err)
}

// TSIGKeysPage returns one bounded page of safe organization key metadata.
func (s *Service) TSIGKeysPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.TSIGKey, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	keys, total, err := s.store.ListTSIGKeysPage(ctx, orgID, limit, offset)
	return keys, total, mapStoreErr(err)
}

// TSIGKey returns metadata for one organization-owned key.
func (s *Service) TSIGKey(ctx context.Context, orgID, actorID, keyID int64) (model.TSIGKey, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.TSIGKey{}, err
	}
	key, err := s.store.TSIGKeyByID(ctx, orgID, keyID)
	return key, mapStoreErr(err)
}

// CreateTSIGKey generates an encrypted shared secret and exposes its raw
// value only in the returned result from this call.
func (s *Service) CreateTSIGKey(ctx context.Context, orgID, actorID int64, name, algorithm string, grants []TSIGGrant, acmeOnly bool, expiresAt *time.Time) (TSIGKeyResult, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return TSIGKeyResult{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 255 {
		return TSIGKeyResult{}, validationError("TSIG key name is required and must be at most 255 characters")
	}
	algorithm, err := normalizeTSIGAlgorithm(algorithm, false)
	if err != nil {
		return TSIGKeyResult{}, err
	}
	grantJSON, err := validateTSIGGrants(grants, acmeOnly)
	if err != nil {
		return TSIGKeyResult{}, err
	}
	if expiresAt != nil && !expiresAt.After(s.clock()) {
		return TSIGKeyResult{}, validationError("TSIG key expiry must be in the future")
	}
	if s.cipher == nil {
		return TSIGKeyResult{}, fmt.Errorf("service: encryption cipher is required for TSIG keys")
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return TSIGKeyResult{}, fmt.Errorf("service: generate TSIG secret: %w", err)
	}
	secret := base64.StdEncoding.EncodeToString(secretBytes)
	for i := range secretBytes {
		secretBytes[i] = 0
	}
	encrypted, err := s.cipher.EncryptString(secret)
	if err != nil {
		return TSIGKeyResult{}, fmt.Errorf("service: encrypt TSIG secret: %w", err)
	}
	key, err := s.store.CreateTSIGKey(ctx, model.TSIGKey{
		OrgID: orgID, Name: name, Algorithm: algorithm, SecretEncrypted: encrypted,
		KeyVersion: s.cipher.Current().Version(), Grants: grantJSON, ACMEOnly: acmeOnly, ExpiresAt: expiresAt,
	}, model.AuditEntry{SubjectID: orgID, Event: store.EventTSIGKeyCreated, ActorType: model.ActorUser, ActorID: actorID,
		Details: encodeDetails(map[string]any{"name": name, "algorithm": algorithm, "acme_only": acmeOnly})})
	if err != nil {
		return TSIGKeyResult{}, mapStoreErr(err)
	}
	return TSIGKeyResult{Key: key, Secret: secret}, nil
}

// ImportTSIGKey persists an existing BIND key without returning its secret.
// Legacy HMAC-MD5 material remains usable for migration and is marked deprecated.
func (s *Service) ImportTSIGKey(ctx context.Context, orgID, actorID int64, name, algorithm, secret string, grants []TSIGGrant) (model.TSIGKey, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return model.TSIGKey{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 255 {
		return model.TSIGKey{}, validationError("TSIG key name is required and must be at most 255 characters")
	}
	algorithm, err := normalizeTSIGAlgorithm(algorithm, true)
	if err != nil {
		return model.TSIGKey{}, err
	}
	if len(secret) == 0 || len(secret) > 4096 {
		return model.TSIGKey{}, validationError("imported TSIG secret must be between 1 and 4096 bytes")
	}
	decoded, decodeErr := base64.StdEncoding.DecodeString(secret)
	if decodeErr != nil {
		decoded, decodeErr = base64.RawStdEncoding.DecodeString(secret)
	}
	if decodeErr != nil || len(decoded) == 0 {
		return model.TSIGKey{}, validationError("imported TSIG secret must be non-empty base64")
	}
	for index := range decoded {
		decoded[index] = 0
	}
	grantJSON, err := validateTSIGGrants(grants, false)
	if err != nil {
		return model.TSIGKey{}, err
	}
	if s.cipher == nil {
		return model.TSIGKey{}, fmt.Errorf("service: encryption cipher is required for TSIG keys")
	}
	encrypted, err := s.cipher.EncryptString(secret)
	if err != nil {
		return model.TSIGKey{}, fmt.Errorf("service: encrypt imported TSIG secret: %w", err)
	}
	key, err := s.store.CreateTSIGKey(ctx, model.TSIGKey{
		OrgID: orgID, Name: name, Algorithm: algorithm, SecretEncrypted: encrypted,
		KeyVersion: s.cipher.Current().Version(), Grants: grantJSON, Deprecated: algorithm == "hmac-md5",
	}, model.AuditEntry{SubjectID: orgID, Event: store.EventTSIGKeyCreated, ActorType: model.ActorUser, ActorID: actorID,
		Details: encodeDetails(map[string]any{"name": name, "algorithm": algorithm, "imported": true, "deprecated": algorithm == "hmac-md5"})})
	if err != nil {
		return model.TSIGKey{}, mapStoreErr(err)
	}
	return key, nil
}

func normalizeTSIGAlgorithm(algorithm string, allowLegacyMD5 bool) (string, error) {
	algorithm = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(algorithm)), ".")
	if algorithm == "" && !allowLegacyMD5 {
		algorithm = "hmac-sha512"
	}
	if algorithm == "hmac-md5.sig-alg.reg.int" {
		algorithm = "hmac-md5"
	}
	switch algorithm {
	case "hmac-sha512", "hmac-sha384", "hmac-sha256", "hmac-sha224", "hmac-sha1":
		return algorithm, nil
	case "hmac-md5":
		if allowLegacyMD5 {
			return algorithm, nil
		}
	}
	return "", validationError("unsupported TSIG algorithm")
}

// IsLegacyTSIGAlgorithm identifies an imported legacy algorithm that remains
// usable for interoperability while its metadata stays marked deprecated.
func IsLegacyTSIGAlgorithm(algorithm string) bool {
	algorithm = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(algorithm)), ".")
	return algorithm == "hmac-md5" || algorithm == "hmac-md5.sig-alg.reg.int"
}

// UpdateTSIGKey changes the grants and lifecycle state of an org-owned key.
func (s *Service) UpdateTSIGKey(ctx context.Context, orgID, actorID int64, keyID int64, grants []TSIGGrant, deprecated bool, expiresAt *time.Time) (model.TSIGKey, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return model.TSIGKey{}, err
	}
	current, err := s.store.TSIGKeyByID(ctx, orgID, keyID)
	if err != nil {
		return model.TSIGKey{}, mapStoreErr(err)
	}
	grantJSON, err := validateTSIGGrants(grants, current.ACMEOnly)
	if err != nil {
		return model.TSIGKey{}, err
	}
	if expiresAt != nil && !expiresAt.After(s.clock()) {
		return model.TSIGKey{}, validationError("TSIG key expiry must be in the future")
	}
	updated, err := s.store.UpdateTSIGKey(ctx, model.TSIGKey{
		ID: keyID, OrgID: orgID, Grants: grantJSON, Deprecated: deprecated, ExpiresAt: expiresAt,
	}, model.AuditEntry{SubjectID: orgID, Event: store.EventTSIGKeyUpdated, ActorType: model.ActorUser,
		ActorID: actorID, Details: encodeDetails(map[string]any{"deprecated": deprecated})})
	return updated, mapStoreErr(err)
}

// RevokeTSIGKey removes one organization-owned key and its signing material.
func (s *Service) RevokeTSIGKey(ctx context.Context, orgID, actorID, keyID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return err
	}
	if err := s.store.DeleteTSIGKey(ctx, orgID, keyID, model.AuditEntry{
		SubjectID: orgID, Event: store.EventTSIGKeyRevoked, ActorType: model.ActorUser,
		ActorID: actorID,
	}); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

func validateTSIGGrants(grants []TSIGGrant, acmeOnly bool) (json.RawMessage, error) {
	if grants == nil {
		grants = []TSIGGrant{}
	}
	for i := range grants {
		grant := &grants[i]
		zone, err := normalizeZoneName(grant.Zone)
		if err != nil || len(grant.Actions) == 0 {
			return nil, validationError("each TSIG grant requires a zone and at least one action")
		}
		grant.Zone = zone
		seen := make(map[string]bool)
		for _, action := range grant.Actions {
			switch action {
			case "update", "transfer", "notify":
			default:
				return nil, validationError("TSIG grant actions must be update, transfer, or notify")
			}
			if seen[action] {
				return nil, validationError("TSIG grant actions must be unique")
			}
			seen[action] = true
		}
		for j, rawName := range grant.Names {
			name, err := normalizeTSIGOwner(rawName)
			if err != nil || (name != zone && !strings.HasSuffix(name, "."+zone)) {
				return nil, validationError("TSIG grant names must be valid names inside their granted zone")
			}
			if acmeOnly && !strings.HasPrefix(name, "_acme-challenge.") {
				return nil, validationError("ACME-only grants may name only _acme-challenge owners")
			}
			grant.Names[j] = name
		}
		for _, typ := range grant.Types {
			if !validRecordType(strings.ToUpper(strings.TrimSpace(typ))) {
				return nil, validationError("TSIG grant record types must be valid DNS types")
			}
		}
		if acmeOnly {
			if len(grant.Names) == 0 {
				return nil, validationError("ACME-only grants must name _acme-challenge owners")
			}
		}
	}
	encoded, err := json.Marshal(grants)
	if err != nil {
		return nil, validationError("TSIG grants are invalid")
	}
	return encoded, nil
}

func normalizeTSIGOwner(raw string) (string, error) {
	name := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if name == "" {
		return "", validationError("TSIG grant owner name is required")
	}
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if label == "" {
			return "", validationError("TSIG grant owner name is invalid")
		}
		if strings.Contains(label, "_") {
			if len(label) > 63 {
				return "", validationError("TSIG grant owner name is invalid")
			}
			for _, char := range label {
				valid := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
					char >= '0' && char <= '9' || char == '-' || char == '_'
				if !valid {
					return "", validationError("TSIG grant owner name is invalid")
				}
				if char >= 'A' && char <= 'Z' {
					labels[i] = strings.ToLower(label)
				}
			}
			continue
		}
		ascii, err := idna.Lookup.ToASCII(label)
		if err != nil {
			return "", validationError("TSIG grant owner name is invalid")
		}
		labels[i] = strings.ToLower(ascii)
	}
	name = mdns.Fqdn(strings.Join(labels, "."))
	if _, valid := mdns.IsDomainName(name); !valid || len(name) > 255 {
		return "", validationError("TSIG grant owner name is invalid")
	}
	return name, nil
}
