package service

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode"

	mdns "github.com/miekg/dns"
	redns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// GSSTSIGIdentities lists the Kerberos identities configured for an organization.
func (s *Service) GSSTSIGIdentities(ctx context.Context, orgID, actorID int64) ([]model.GSSTSIGIdentity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	identities, err := s.store.ListGSSTSIGIdentities(ctx, orgID)
	return identities, mapStoreErr(err)
}

// GSSTSIGIdentitiesPage returns one bounded page of organization identities.
func (s *Service) GSSTSIGIdentitiesPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.GSSTSIGIdentity, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	identities, total, err := s.store.ListGSSTSIGIdentitiesPage(ctx, orgID, limit, offset)
	return identities, total, mapStoreErr(err)
}

// GSSTSIGIdentity reads one organization-owned Kerberos identity.
func (s *Service) GSSTSIGIdentity(ctx context.Context, orgID, actorID, identityID int64) (model.GSSTSIGIdentity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	identity, err := s.store.GSSTSIGIdentityByID(ctx, orgID, identityID)
	return identity, mapStoreErr(err)
}

// CreateGSSTSIGIdentity maps a Kerberos principal to validated update-only grants.
func (s *Service) CreateGSSTSIGIdentity(ctx context.Context, orgID, actorID int64, principal, realm string, grants []TSIGGrant) (model.GSSTSIGIdentity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	principal, realm, err := validateGSSTSIGPrincipal(principal, realm)
	if err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	grantJSON, err := validateTSIGGrants(grants, false)
	if err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	for _, grant := range grants {
		for _, action := range grant.Actions {
			if action != "update" {
				return model.GSSTSIGIdentity{}, validationError("GSS-TSIG identities may grant only DNS updates")
			}
		}
	}
	identity, err := s.store.CreateGSSTSIGIdentity(ctx, model.GSSTSIGIdentity{
		OrgID: orgID, Principal: principal, Realm: realm, Grants: grantJSON, Enabled: true,
	}, model.AuditEntry{SubjectID: orgID, Event: store.EventGSSTSIGIdentityCreated,
		ActorType: model.ActorUser, ActorID: actorID,
		Details: encodeDetails(map[string]any{"principal": principal, "realm": realm})})
	return identity, mapStoreErr(err)
}

// UpdateGSSTSIGIdentity changes the update grants or enables/disables an identity.
func (s *Service) UpdateGSSTSIGIdentity(ctx context.Context, orgID, actorID, identityID int64, realm string, grants []TSIGGrant, enabled bool) (model.GSSTSIGIdentity, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermKeysManage); err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	current, err := s.store.GSSTSIGIdentityByID(ctx, orgID, identityID)
	if err != nil {
		return model.GSSTSIGIdentity{}, mapStoreErr(err)
	}
	_, realm, err = validateGSSTSIGPrincipal(current.Principal, realm)
	if err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	grantJSON, err := validateTSIGGrants(grants, false)
	if err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	for _, grant := range grants {
		for _, action := range grant.Actions {
			if action != "update" {
				return model.GSSTSIGIdentity{}, validationError("GSS-TSIG identities may grant only DNS updates")
			}
		}
	}
	event := store.EventGSSTSIGIdentityUpdated
	if current.Enabled && !enabled {
		event = store.EventGSSTSIGIdentityRevoked
	}
	identity, err := s.store.UpdateGSSTSIGIdentity(ctx, model.GSSTSIGIdentity{
		ID: identityID, OrgID: orgID, Principal: current.Principal,
		Realm: realm, Grants: grantJSON, Enabled: enabled,
	}, model.AuditEntry{SubjectID: orgID, Event: event, ActorType: model.ActorUser,
		ActorID: actorID, Details: encodeDetails(map[string]any{"enabled": enabled})})
	return identity, mapStoreErr(err)
}

func validateGSSTSIGPrincipal(principal, realm string) (string, string, error) {
	principal = strings.TrimSpace(principal)
	realm = strings.TrimSpace(realm)
	if principal == "" || len(principal) > 1024 || hasControlCharacters(principal) {
		return "", "", validationError("GSS-TSIG principal is required and must be a valid Kerberos principal")
	}
	if realm == "" || len(realm) > 255 || hasControlCharacters(realm) {
		return "", "", validationError("GSS-TSIG realm is required and must be a valid Kerberos realm")
	}
	if separator := strings.LastIndexByte(principal, '@'); separator >= 0 &&
		(separator == 0 || !strings.EqualFold(principal[separator+1:], realm)) {
		return "", "", validationError("GSS-TSIG realm must match any realm embedded in the principal")
	}
	return principal, realm, nil
}

func hasControlCharacters(value string) bool {
	for _, character := range value {
		if unicode.IsControl(character) {
			return true
		}
	}
	return false
}

// AuthorizeGSSTSIGUpdate checks that an enabled Kerberos identity grants every
// prerequisite and update operation in the request.
func AuthorizeGSSTSIGUpdate(identity model.GSSTSIGIdentity, update redns.UpdateRequest) bool {
	if identity.ID < 1 || !identity.Enabled {
		return false
	}
	return AuthorizeTSIGUpdate(model.TSIGKey{
		ID: identity.ID, OrgID: identity.OrgID, Grants: identity.Grants,
	}, update, time.Time{})
}

// ApplyGSSTSIGUpdate authorizes a GSS-TSIG principal against the organization
// that owns the requested zone and persists or forwards the update.
func ApplyGSSTSIGUpdate(ctx context.Context, data *store.Store, principal string, message *mdns.Msg, at time.Time, forwarders ...SecondaryUpdateForwarder) (int, error) {
	if data == nil || strings.TrimSpace(principal) == "" {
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
	identity, err := data.GSSTSIGIdentityByPeerName(ctx, zone.OrgID, principal)
	if err != nil || !identity.Enabled {
		return mdns.RcodeNotAuth, nil
	}
	if !AuthorizeGSSTSIGUpdate(identity, update) {
		if err := recordGSSTSIGUpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeRefused, "not_authorized"); err != nil {
			return mdns.RcodeServerFailure, err
		}
		return mdns.RcodeRefused, nil
	}
	if zone.Kind == "secondary" {
		keys, err := data.ListTSIGKeys(ctx, zone.OrgID)
		if err != nil {
			return mdns.RcodeServerFailure, err
		}
		var forwardKey *model.TSIGKey
		for index := range keys {
			if AuthorizeTSIGUpdate(keys[index], update, at) {
				forwardKey = &keys[index]
				break
			}
		}
		if forwardKey == nil || len(forwarders) == 0 || forwarders[0] == nil {
			if err := recordGSSTSIGUpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeServerFailure, "secondary_forward_failed"); err != nil {
				return mdns.RcodeServerFailure, err
			}
			return mdns.RcodeServerFailure, nil
		}
		rcode, err := forwarders[0](ctx, zone, *forwardKey, message.Copy())
		if err != nil {
			if auditErr := recordGSSTSIGUpdateAttempt(ctx, data, identity, update.ZoneName, mdns.RcodeServerFailure, "secondary_forward_failed"); auditErr != nil {
				return mdns.RcodeServerFailure, auditErr
			}
			return mdns.RcodeServerFailure, err
		}
		if err := recordGSSTSIGUpdateAttempt(ctx, data, identity, update.ZoneName, rcode, "secondary_forwarded"); err != nil {
			return mdns.RcodeServerFailure, err
		}
		return rcode, nil
	}
	rcode, _, err = data.ApplyDNSUpdateAs(ctx, zone.OrgID, zone.ID, update, model.ActorGSSTSIG, identity.ID)
	return rcode, err
}

func recordGSSTSIGUpdateAttempt(ctx context.Context, data *store.Store, identity model.GSSTSIGIdentity, zoneName string, rcode int, reason string) error {
	details, err := json.Marshal(struct {
		Zone   string `json:"zone,omitempty"`
		RCode  int    `json:"rcode"`
		Reason string `json:"reason"`
	}{Zone: mdns.CanonicalName(zoneName), RCode: rcode, Reason: reason})
	if err != nil {
		return err
	}
	return data.RecordOrgAudit(ctx, model.AuditEntry{
		SubjectID: identity.OrgID,
		Event:     store.EventDNSUpdateAttempt,
		ActorType: model.ActorGSSTSIG,
		ActorID:   identity.ID,
		Details:   string(details),
	})
}
