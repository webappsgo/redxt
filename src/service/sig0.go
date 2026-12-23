package service

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	redns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

func (s *Service) SIG0Identities(ctx context.Context, orgID, actorID int64) ([]model.SIG0Identity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	identities, err := s.store.ListSIG0Identities(ctx, orgID)
	return identities, mapStoreErr(err)
}

// SIG0IdentitiesPage returns one bounded page of organization identities.
func (s *Service) SIG0IdentitiesPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.SIG0Identity, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	identities, total, err := s.store.ListSIG0IdentitiesPage(ctx, orgID, limit, offset)
	return identities, total, mapStoreErr(err)
}

func (s *Service) SIG0Identity(ctx context.Context, orgID, actorID, identityID int64) (model.SIG0Identity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.SIG0Identity{}, err
	}
	identity, err := s.store.SIG0IdentityByID(ctx, orgID, identityID)
	return identity, mapStoreErr(err)
}

func (s *Service) CreateSIG0Identity(ctx context.Context, orgID, actorID int64, keyRecord string, grants []TSIGGrant, expiresAt *time.Time) (model.SIG0Identity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return model.SIG0Identity{}, err
	}
	key, err := redns.ParseSIG0KeyRecord(keyRecord)
	if err != nil {
		return model.SIG0Identity{}, validationError("a valid public DNS KEY record is required")
	}
	grantJSON, err := validateSIG0Grants(grants)
	if err != nil {
		return model.SIG0Identity{}, err
	}
	if expiresAt != nil && !expiresAt.After(s.now()) {
		return model.SIG0Identity{}, validationError("SIG(0) identity expiry must be in the future")
	}
	identity, err := s.store.CreateSIG0Identity(ctx, model.SIG0Identity{
		OrgID: orgID, SignerName: mdns.CanonicalName(key.Hdr.Name), KeyRR: key.String(),
		Grants: grantJSON, Enabled: true, ExpiresAt: expiresAt,
	}, model.AuditEntry{SubjectID: orgID, Event: store.EventSIG0IdentityCreated,
		ActorType: model.ActorUser, ActorID: actorID,
		Details: encodeDetails(map[string]any{"signer_name": mdns.CanonicalName(key.Hdr.Name)})})
	return identity, mapStoreErr(err)
}

func (s *Service) UpdateSIG0Identity(ctx context.Context, orgID, actorID, identityID int64, keyRecord string, grants []TSIGGrant, enabled bool, expiresAt *time.Time) (model.SIG0Identity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return model.SIG0Identity{}, err
	}
	current, err := s.store.SIG0IdentityByID(ctx, orgID, identityID)
	if err != nil {
		return model.SIG0Identity{}, mapStoreErr(err)
	}
	if strings.TrimSpace(keyRecord) == "" {
		keyRecord = current.KeyRR
	}
	key, err := redns.ParseSIG0KeyRecord(keyRecord)
	if err != nil || !strings.EqualFold(mdns.CanonicalName(key.Hdr.Name), current.SignerName) {
		return model.SIG0Identity{}, validationError("the public KEY record must retain the registered signer name")
	}
	grantJSON, err := validateSIG0Grants(grants)
	if err != nil {
		return model.SIG0Identity{}, err
	}
	if expiresAt != nil && !expiresAt.After(s.now()) {
		return model.SIG0Identity{}, validationError("SIG(0) identity expiry must be in the future")
	}
	event := store.EventSIG0IdentityUpdated
	if current.Enabled && !enabled {
		event = store.EventSIG0IdentityRevoked
	}
	identity, err := s.store.UpdateSIG0Identity(ctx, model.SIG0Identity{
		ID: identityID, OrgID: orgID, SignerName: current.SignerName, KeyRR: key.String(),
		Grants: grantJSON, Enabled: enabled, ExpiresAt: expiresAt,
	}, model.AuditEntry{SubjectID: orgID, Event: event, ActorType: model.ActorUser,
		ActorID: actorID, Details: encodeDetails(map[string]any{"enabled": enabled})})
	return identity, mapStoreErr(err)
}

func validateSIG0Grants(grants []TSIGGrant) (json.RawMessage, error) {
	grantJSON, err := validateTSIGGrants(grants, false)
	if err != nil {
		return nil, err
	}
	for _, grant := range grants {
		for _, action := range grant.Actions {
			if action != "update" {
				return nil, validationError("SIG(0) identities may grant only DNS updates")
			}
		}
	}
	return grantJSON, nil
}

func AuthorizeSIG0Update(identity model.SIG0Identity, update redns.UpdateRequest, at time.Time) bool {
	if identity.ID < 1 || !identity.Enabled || identity.ExpiresAt != nil && !identity.ExpiresAt.After(at) {
		return false
	}
	return AuthorizeTSIGUpdate(model.TSIGKey{ID: identity.ID, OrgID: identity.OrgID, Grants: identity.Grants}, update, at)
}

func ApplySIG0Update(ctx context.Context, data *store.Store, signerName string, message *mdns.Msg, wire []byte, at time.Time, forwarders ...SecondaryUpdateForwarder) (int, error) {
	if data == nil || strings.TrimSpace(signerName) == "" || len(wire) == 0 {
		return mdns.RcodeServerFailure, nil
	}
	update, rcode, err := redns.ParseUpdateRequest(message)
	if err != nil {
		return rcode, nil
	}
	zone, err := data.ActiveZoneByNameGlobal(ctx, update.ZoneName)
	if err != nil {
		return mdns.RcodeNotAuth, nil
	}
	identity, err := data.SIG0IdentityBySignerName(ctx, zone.OrgID, mdns.CanonicalName(signerName))
	if err != nil {
		return mdns.RcodeNotAuth, nil
	}
	key, err := redns.ParseSIG0KeyRecord(identity.KeyRR)
	if err != nil || redns.VerifySIG0RequestWire(message, key, at, wire) != nil {
		if auditErr := recordSIG0UpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeNotAuth, "invalid_signature"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return mdns.RcodeNotAuth, nil
	}
	if !AuthorizeSIG0Update(identity, update, at) {
		if auditErr := recordSIG0UpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeRefused, "not_authorized"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return mdns.RcodeRefused, nil
	}
	if zone.Kind == "secondary" {
		keys, listErr := data.ListTSIGKeys(ctx, zone.OrgID)
		if listErr != nil {
			return mdns.RcodeServerFailure, listErr
		}
		var forwardKey *model.TSIGKey
		for index := range keys {
			if AuthorizeTSIGUpdate(keys[index], update, at) {
				forwardKey = &keys[index]
				break
			}
		}
		if forwardKey == nil || len(forwarders) == 0 || forwarders[0] == nil {
			if auditErr := recordSIG0UpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeServerFailure, "secondary_forward_failed"); auditErr != nil {
				return mdns.RcodeServerFailure, auditErr
			}
			return mdns.RcodeServerFailure, nil
		}
		forwarded := message.Copy()
		forwarded.Extra = removeSIG0Records(forwarded.Extra)
		rcode, err := forwarders[0](ctx, zone, *forwardKey, forwarded)
		if err != nil {
			if auditErr := recordSIG0UpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeServerFailure, "secondary_forward_failed"); auditErr != nil {
				return mdns.RcodeServerFailure, auditErr
			}
			return mdns.RcodeServerFailure, err
		}
		if auditErr := recordSIG0UpdateAttempt(ctx, data, identity, update.ZoneName, rcode, "secondary_forwarded"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return rcode, nil
	}
	rcode, _, err = data.ApplyDNSUpdateAs(ctx, zone.OrgID, zone.ID, update, model.ActorSIG0, identity.ID)
	return rcode, err
}

func removeSIG0Records(records []mdns.RR) []mdns.RR {
	filtered := make([]mdns.RR, 0, len(records))
	for _, record := range records {
		if record == nil || record.Header().Rrtype != mdns.TypeSIG {
			filtered = append(filtered, record)
		}
	}
	return filtered
}

func recordSIG0UpdateAttempt(ctx context.Context, data *store.Store, identity model.SIG0Identity, zoneName string, rcode int, reason string) error {
	details, err := json.Marshal(struct {
		Zone   string `json:"zone,omitempty"`
		RCode  int    `json:"rcode"`
		Reason string `json:"reason"`
	}{Zone: mdns.CanonicalName(zoneName), RCode: rcode, Reason: reason})
	if err != nil {
		return err
	}
	return data.RecordOrgAudit(ctx, model.AuditEntry{SubjectID: identity.OrgID, Event: store.EventDNSUpdateAttempt,
		ActorType: model.ActorSIG0, ActorID: identity.ID, Details: string(details)})
}
