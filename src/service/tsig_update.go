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
)

// SecondaryUpdateForwarder sends an authorized UPDATE through a secondary to
// its configured master using the authenticated key identity.
type SecondaryUpdateForwarder func(context.Context, model.Zone, model.TSIGKey, *mdns.Msg) (int, error)

// ApplyTSIGUpdate authorizes an authenticated TSIG identity, applies primary
// updates locally, and forwards secondary updates through the configured
// master using the optional forwarder.
func ApplyTSIGUpdate(ctx context.Context, data *store.Store, keyName string, message *mdns.Msg, at time.Time, forwarders ...SecondaryUpdateForwarder) (int, error) {
	if data == nil {
		return mdns.RcodeServerFailure, nil
	}
	key, err := data.TSIGKeyByName(ctx, keyName)
	if err != nil {
		return mdns.RcodeNotAuth, nil
	}
	update, rcode, err := redns.ParseUpdateRequest(message)
	if err != nil {
		if auditErr := recordTSIGUpdateAttempt(ctx, data, key, "", rcode, "malformed"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return rcode, nil
	}
	if !AuthorizeTSIGUpdate(key, update, at) {
		if auditErr := recordTSIGUpdateAttempt(ctx, data, key, update.ZoneName, mdns.RcodeRefused, "not_authorized"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return mdns.RcodeRefused, nil
	}
	zone, err := data.ActiveZoneByName(ctx, key.OrgID, update.ZoneName)
	if err != nil {
		if auditErr := recordTSIGUpdateAttempt(ctx, data, key, update.ZoneName, mdns.RcodeNotAuth, "zone_unavailable"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return mdns.RcodeNotAuth, nil
	}
	if zone.Kind == "secondary" {
		if len(forwarders) == 0 || forwarders[0] == nil {
			if auditErr := recordTSIGUpdateAttempt(ctx, data, key, update.ZoneName, mdns.RcodeServerFailure, "secondary_forward_failed"); auditErr != nil {
				return mdns.RcodeServerFailure, auditErr
			}
			return mdns.RcodeServerFailure, nil
		}
		rcode, forwardErr := forwarders[0](ctx, zone, key, message.Copy())
		if forwardErr != nil {
			if auditErr := recordTSIGUpdateAttempt(ctx, data, key, update.ZoneName, mdns.RcodeServerFailure, "secondary_forward_failed"); auditErr != nil {
				return mdns.RcodeServerFailure, auditErr
			}
			return mdns.RcodeServerFailure, forwardErr
		}
		if auditErr := recordTSIGUpdateAttempt(ctx, data, key, update.ZoneName, rcode, "secondary_forwarded"); auditErr != nil {
			return mdns.RcodeServerFailure, auditErr
		}
		return rcode, nil
	}
	rcode, _, err = data.ApplyDNSUpdate(ctx, key.OrgID, zone.ID, update, key.ID)
	return rcode, err
}

func recordTSIGUpdateAttempt(ctx context.Context, data *store.Store, key model.TSIGKey, zoneName string, rcode int, reason string) error {
	details, err := json.Marshal(struct {
		Zone   string `json:"zone,omitempty"`
		RCode  int    `json:"rcode"`
		Reason string `json:"reason"`
	}{Zone: mdns.CanonicalName(zoneName), RCode: rcode, Reason: reason})
	if err != nil {
		return err
	}
	return data.RecordOrgAudit(ctx, model.AuditEntry{
		SubjectID: key.OrgID,
		Event:     store.EventDNSUpdateAttempt,
		ActorType: model.ActorTSIG,
		ActorID:   key.ID,
		Details:   string(details),
	})
}

// AuthorizeTSIGUpdate reports whether a live TSIG key grants every name and
// type referenced by an UPDATE request. Invalid stored grants fail closed.
func AuthorizeTSIGUpdate(key model.TSIGKey, update redns.UpdateRequest, at time.Time) bool {
	if key.ID < 1 || key.Deprecated && !IsLegacyTSIGAlgorithm(key.Algorithm) || key.ExpiresAt != nil && !key.ExpiresAt.After(at) {
		return false
	}
	var grants []TSIGGrant
	if len(key.Grants) == 0 || json.Unmarshal(key.Grants, &grants) != nil {
		return false
	}
	zone := mdns.CanonicalName(update.ZoneName)
	matching := make([]TSIGGrant, 0, len(grants))
	for _, grant := range grants {
		if mdns.CanonicalName(grant.Zone) != zone || !hasTSIGUpdateAction(grant.Actions) {
			continue
		}
		matching = append(matching, grant)
	}
	if len(matching) == 0 {
		return false
	}
	for _, prerequisite := range update.Prerequisites {
		if !authorizedUpdateTarget(matching, prerequisite.Name, prerequisite.Type) {
			return false
		}
		if key.ACMEOnly && !strings.HasPrefix(mdns.CanonicalName(prerequisite.Name), "_acme-challenge.") {
			return false
		}
		for _, record := range prerequisite.Records {
			if record == nil || !authorizedUpdateTarget(matching, record.Header().Name, record.Header().Rrtype) {
				return false
			}
		}
	}
	for _, operation := range update.Operations {
		typ := operation.Type
		if operation.Record != nil {
			typ = operation.Record.Header().Rrtype
		}
		if !authorizedUpdateTarget(matching, operation.Name, typ) {
			return false
		}
		if key.ACMEOnly && (typ != mdns.TypeTXT || operation.Kind == redns.UpdateDeleteName ||
			!strings.HasPrefix(mdns.CanonicalName(operation.Name), "_acme-challenge.")) {
			return false
		}
	}
	return true
}

func hasTSIGUpdateAction(actions []string) bool {
	for _, action := range actions {
		if action == "update" {
			return true
		}
	}
	return false
}

func authorizedUpdateTarget(grants []TSIGGrant, name string, recordType uint16) bool {
	canonicalName := mdns.CanonicalName(name)
	for _, grant := range grants {
		nameAllowed := len(grant.Names) == 0
		for _, permittedName := range grant.Names {
			if mdns.CanonicalName(permittedName) == canonicalName {
				nameAllowed = true
				break
			}
		}
		if !nameAllowed {
			continue
		}
		if len(grant.Types) == 0 {
			return true
		}
		if recordType == mdns.TypeANY {
			continue
		}
		typeName := strings.ToUpper(mdns.TypeToString[recordType])
		if typeName == "" {
			continue
		}
		for _, permittedType := range grant.Types {
			if strings.EqualFold(permittedType, typeName) {
				return true
			}
		}
	}
	return false
}
