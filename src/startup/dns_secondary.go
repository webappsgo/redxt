package startup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	userservice "github.com/webappsgo/redxt/src/service"
)

func (s *Server) syncSecondaryZones(ctx context.Context) error {
	data := store.New(s.UsersDB)
	zones, err := data.ListSecondaryZones(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var failures []string
	for _, zone := range zones {
		state, found, stateErr := data.SecondaryZoneTransferState(ctx, zone.ID)
		if stateErr != nil {
			s.Log.Protocol("dns", "xfer-in", slog.LevelError, "secondary DNS transfer state unavailable", slog.String("zone", zone.Name))
			failures = append(failures, "could not read transfer state for "+zone.Name)
			continue
		}
		if found && !secondaryZoneTransferDue(zone, state, now) {
			continue
		}
		if syncErr := s.syncSecondaryZone(ctx, data, zone, now, found && state.LastSuccessAt != nil); syncErr != nil {
			s.Log.Protocol("dns", "xfer-in", slog.LevelWarn, "secondary DNS zone transfer failed", slog.String("zone", zone.Name))
			_ = data.RecordSecondaryZoneTransfer(ctx, zone.ID, now, false, "secondary transfer failed")
			failures = append(failures, "secondary transfer failed for "+zone.Name)
			continue
		}
		s.Log.Protocol("dns", "xfer-in", slog.LevelInfo, "secondary DNS zone transfer completed", slog.String("zone", zone.Name))
		if stateErr := data.RecordSecondaryZoneTransfer(ctx, zone.ID, now, true, ""); stateErr != nil {
			s.Log.Protocol("dns", "xfer-in", slog.LevelError, "secondary DNS transfer state could not be saved", slog.String("zone", zone.Name))
			failures = append(failures, "could not persist transfer state for "+zone.Name)
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func secondaryZoneTransferDue(zone model.Zone, state store.SecondaryTransferState, now time.Time) bool {
	if state.RefreshRequested {
		return true
	}
	retry := time.Duration(zone.Retry) * time.Second
	if retry <= 0 {
		retry = time.Hour
	}
	if state.LastAttemptAt != nil && (state.LastSuccessAt == nil || state.LastAttemptAt.After(*state.LastSuccessAt)) &&
		now.Before(state.LastAttemptAt.Add(retry)) {
		return false
	}
	if state.LastSuccessAt == nil {
		return true
	}
	refresh := time.Duration(zone.Refresh) * time.Second
	if refresh <= 0 {
		refresh = 24 * time.Hour
	}
	return !now.Before(state.LastSuccessAt.Add(refresh))
}

func (s *Server) syncSecondaryZone(ctx context.Context, data *store.Store, zone model.Zone, now time.Time, serialKnown bool) error {
	key, err := s.secondaryTransferKey(ctx, data, zone, now)
	if err != nil {
		return err
	}
	currentRecords, err := data.ListZoneRecords(ctx, zone.OrgID, zone.ID)
	if err != nil {
		return err
	}
	current := make([]mdns.RR, 0, len(currentRecords))
	for _, record := range currentRecords {
		rr, parseErr := mdns.NewRR(fmt.Sprintf("%s %d IN %s %s", record.Name, record.TTL, record.Type, record.RData))
		if parseErr != nil {
			return errors.New("stored secondary record is invalid")
		}
		current = append(current, rr)
	}
	transferZone := dns.Zone{
		ID: zone.ID, Name: zone.Name, Kind: zone.Kind, Serial: zone.Serial, SerialKnown: serialKnown || len(currentRecords) > 0,
		MName: zone.MName, RName: zone.RName, Refresh: zone.Refresh, Retry: zone.Retry,
		Expire: zone.Expire, MinimumTTL: zone.MinimumTTL, SOATTL: zone.SOATTL, DefaultTTL: zone.DefaultTTL,
	}
	snapshot, err := dns.FetchSecondarySnapshot(ctx, transferZone, zone.Primaries, current, key.Name, key.Algorithm, key.Secret)
	if err != nil {
		return err
	}
	if snapshot.NoChange {
		return nil
	}
	zone.Serial = snapshot.Zone.Serial
	zone.MName, zone.RName = snapshot.Zone.MName, snapshot.Zone.RName
	zone.Refresh, zone.Retry, zone.Expire = snapshot.Zone.Refresh, snapshot.Zone.Retry, snapshot.Zone.Expire
	zone.SOATTL, zone.MinimumTTL = snapshot.Zone.SOATTL, snapshot.Zone.MinimumTTL
	records := make([]model.Record, 0, len(snapshot.Records))
	for _, rr := range snapshot.Records {
		rdata, ok := secondaryRRData(rr.String())
		if !ok {
			return errors.New("transferred resource record cannot be represented")
		}
		typ := mdns.TypeToString[rr.Header().Rrtype]
		if typ == "" {
			typ = fmt.Sprintf("TYPE%d", rr.Header().Rrtype)
		}
		records = append(records, model.Record{
			OrgID: zone.OrgID, ZoneID: zone.ID, Name: mdns.CanonicalName(rr.Header().Name),
			Type: typ, Class: "IN", TTL: rr.Header().Ttl, RData: rdata, Healthy: true,
		})
	}
	return data.ReplaceSecondaryZone(ctx, zone, records)
}

func (s *Server) forwardSecondaryUpdate(ctx context.Context, zone model.Zone, key model.TSIGKey, message *mdns.Msg) (int, error) {
	if s.EncryptionKeys == nil {
		return mdns.RcodeServerFailure, errors.New("TSIG encryption is unavailable")
	}
	secret, err := s.EncryptionKeys.DecryptString(key.SecretEncrypted)
	if err != nil {
		return mdns.RcodeServerFailure, errors.New("secondary update credential cannot be decrypted")
	}
	algorithm, ok := secondaryTSIGAlgorithm(key.Algorithm)
	if !ok {
		return mdns.RcodeServerFailure, errors.New("secondary update credential uses an unsupported TSIG algorithm")
	}
	response, err := dns.ForwardTSIGUpdate(ctx, zone.Primaries, message, key.Name, algorithm, secret)
	if err != nil {
		return mdns.RcodeServerFailure, err
	}
	return response.Rcode, nil
}

func secondaryRRData(rendered string) (string, bool) {
	index := 0
	for token := 0; token < 4; token++ {
		for index < len(rendered) && (rendered[index] == ' ' || rendered[index] == '\t' || rendered[index] == '\r' || rendered[index] == '\n') {
			index++
		}
		start := index
		for index < len(rendered) && rendered[index] != ' ' && rendered[index] != '\t' && rendered[index] != '\r' && rendered[index] != '\n' {
			index++
		}
		if start == index {
			return "", false
		}
	}
	for index < len(rendered) && (rendered[index] == ' ' || rendered[index] == '\t') {
		index++
	}
	if index == len(rendered) {
		return "", false
	}
	return rendered[index:], true
}

type secondaryTransferCredential struct {
	Name      string
	Algorithm string
	Secret    string
}

func (s *Server) secondaryTransferKey(ctx context.Context, data *store.Store, zone model.Zone, now time.Time) (secondaryTransferCredential, error) {
	if s.EncryptionKeys == nil {
		return secondaryTransferCredential{}, errors.New("TSIG encryption is unavailable")
	}
	keys, err := data.ListTSIGKeys(ctx, zone.OrgID)
	if err != nil {
		return secondaryTransferCredential{}, err
	}
	var selected *model.TSIGKey
	for i := range keys {
		key := &keys[i]
		if key.Deprecated && !userservice.IsLegacyTSIGAlgorithm(key.Algorithm) || key.ACMEOnly || key.ExpiresAt != nil && !key.ExpiresAt.After(now) {
			continue
		}
		var grants []userservice.TSIGGrant
		if json.Unmarshal(key.Grants, &grants) != nil {
			continue
		}
		allowed := false
		for _, grant := range grants {
			if mdns.CanonicalName(grant.Zone) == mdns.CanonicalName(zone.Name) &&
				containsTransferAction(grant.Actions) && len(grant.Names) == 0 && len(grant.Types) == 0 {
				allowed = true
				break
			}
		}
		if !allowed {
			continue
		}
		if selected != nil {
			return secondaryTransferCredential{}, errors.New("secondary zone has multiple active transfer credentials")
		}
		selected = key
	}
	if selected == nil {
		return secondaryTransferCredential{}, errors.New("secondary zone has no active TSIG key with an unrestricted transfer grant")
	}
	secret, err := s.EncryptionKeys.DecryptString(selected.SecretEncrypted)
	if err != nil {
		return secondaryTransferCredential{}, errors.New("secondary zone transfer credential cannot be decrypted")
	}
	algorithm, ok := secondaryTSIGAlgorithm(selected.Algorithm)
	if !ok {
		return secondaryTransferCredential{}, errors.New("secondary zone transfer credential uses an unsupported TSIG algorithm")
	}
	return secondaryTransferCredential{Name: mdns.CanonicalName(selected.Name), Algorithm: algorithm, Secret: secret}, nil
}

func containsTransferAction(actions []string) bool {
	for _, action := range actions {
		if action == "transfer" {
			return true
		}
	}
	return false
}

func secondaryTSIGAlgorithm(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "hmac-sha512":
		return mdns.HmacSHA512, true
	case "hmac-sha384":
		return mdns.HmacSHA384, true
	case "hmac-sha256":
		return mdns.HmacSHA256, true
	case "hmac-sha224":
		return mdns.HmacSHA224, true
	case "hmac-sha1":
		return mdns.HmacSHA1, true
	case "hmac-md5":
		return mdns.HmacMD5, true
	default:
		return "", false
	}
}
