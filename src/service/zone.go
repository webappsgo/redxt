package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/net/idna"
)

// ZoneInput contains the settings accepted when an organization creates a zone.
type ZoneInput struct {
	Name          string
	Kind          string
	Primaries     []string
	AlsoNotify    []string
	AllowTransfer []string
	View          string
	Serial        uint32
	SerialPolicy  string
	MName         string
	RName         string
	Refresh       uint32
	Retry         uint32
	Expire        uint32
	MinimumTTL    uint32
	SOATTL        uint32
	SOAComment    string
	DefaultTTL    uint32
}

// RecordInput contains one resource record in DNS presentation format.
type RecordInput struct {
	Name     string
	Type     string
	Class    string
	TTL      uint32
	RData    string
	Priority int
	Weight   int
	GeoScope string
	Healthy  *bool
	Disabled *bool
	Comment  string
}

// NormalizeBINDComment removes control characters and the BIND delimiter from
// parser comments before they are persisted or rendered into a zone file.
func NormalizeBINDComment(comment string) string {
	comment = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, comment)
	comment = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(comment), ";"))
	return comment
}

func normalizeZoneName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", validationError("zone name is required")
	}
	name, err := idna.Lookup.ToASCII(strings.TrimSuffix(name, "."))
	if err != nil {
		return "", validationError("zone name is invalid")
	}
	name = strings.ToLower(mdns.Fqdn(name))
	if _, valid := mdns.IsDomainName(name); !valid || len(name) > 255 {
		return "", validationError("zone name is invalid")
	}
	return name, nil
}

func zoneDefaults(in ZoneInput) (model.Zone, error) {
	name, err := normalizeZoneName(in.Name)
	if err != nil {
		return model.Zone{}, err
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "primary"
	}
	switch kind {
	case "primary", "secondary", "forward", "stub":
	default:
		return model.Zone{}, validationError("zone kind must be primary, secondary, forward, or stub")
	}
	serialPolicy := strings.ToLower(strings.TrimSpace(in.SerialPolicy))
	if serialPolicy == "" {
		serialPolicy = "date"
	}
	switch serialPolicy {
	case "date", "unixtime", "increment":
	default:
		return model.Zone{}, validationError("zone serial policy must be date, unixtime, or increment")
	}
	view := strings.TrimSpace(in.View)
	if view == "" {
		view = "default"
	}
	primaries, err := normalizeZonePrimaries(in.Primaries)
	if err != nil {
		return model.Zone{}, err
	}
	alsoNotify, err := normalizeZoneEndpoints(in.AlsoNotify, "notification targets")
	if err != nil {
		return model.Zone{}, err
	}
	allowTransfer, err := normalizeZoneTransferNetworks(in.AllowTransfer)
	if err != nil {
		return model.Zone{}, err
	}
	if kind == "secondary" && len(primaries) == 0 {
		return model.Zone{}, validationError("secondary zones require at least one primary server")
	}
	zone := model.Zone{
		Name: name, Kind: kind, View: view, Serial: in.Serial, SerialPolicy: serialPolicy,
		Primaries: primaries, AlsoNotify: alsoNotify, AllowTransfer: allowTransfer,
		MName: in.MName, RName: in.RName, Refresh: in.Refresh,
		Retry: in.Retry, Expire: in.Expire, MinimumTTL: in.MinimumTTL, SOATTL: in.SOATTL,
		SOAComment: NormalizeBINDComment(in.SOAComment),
		DefaultTTL: in.DefaultTTL, DNSSECEnabled: true, NSEC3: true,
	}
	if zone.Refresh == 0 {
		zone.Refresh = 86400
	}
	if zone.Retry == 0 {
		zone.Retry = 7200
	}
	if zone.Expire == 0 {
		zone.Expire = 3600000
	}
	if zone.MinimumTTL == 0 {
		zone.MinimumTTL = 3600
	}
	if zone.SOATTL == 0 {
		zone.SOATTL = zone.MinimumTTL
	}
	if zone.DefaultTTL == 0 {
		zone.DefaultTTL = 3600
	}
	return zone, nil
}

func normalizeZoneTransferNetworks(values []string) ([]string, error) {
	if len(values) > 256 {
		return nil, validationError("a zone may have at most 256 transfer networks")
	}
	networks := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addressErr := netip.ParseAddr(value)
			if addressErr != nil {
				return nil, validationError("transfer networks must be IP addresses or CIDR prefixes")
			}
			address = address.Unmap()
			prefix = netip.PrefixFrom(address, address.BitLen())
		} else if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, validationError("IPv4-mapped transfer prefixes must have at least 96 prefix bits")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 {
			return nil, validationError("unrestricted transfer networks are not allowed")
		}
		canonical := prefix.String()
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		networks = append(networks, canonical)
	}
	return networks, nil
}

func normalizeZonePrimaries(values []string) ([]string, error) {
	return normalizeZoneEndpoints(values, "primary servers")
}

func normalizeZoneEndpoints(values []string, description string) ([]string, error) {
	if len(values) > 16 {
		return nil, validationError("a zone may have at most 16 " + description)
	}
	endpoints := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		host, port := value, "53"
		if address, err := netip.ParseAddr(value); err == nil {
			host = address.String()
		} else if strings.Contains(value, ":") {
			parsedHost, parsedPort, err := net.SplitHostPort(value)
			if err != nil {
				return nil, validationError(description + " must be host, IP, or host:port values")
			}
			host, port = parsedHost, parsedPort
		}
		parsedPort, err := strconv.ParseUint(port, 10, 16)
		if err != nil || parsedPort == 0 {
			return nil, validationError(description + " ports must be between 1 and 65535")
		}
		if address, err := netip.ParseAddr(host); err == nil {
			host = address.String()
		} else {
			ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
			if err != nil || ascii == "" {
				return nil, validationError(description + " host is invalid")
			}
			if _, valid := mdns.IsDomainName(mdns.Fqdn(ascii)); !valid {
				return nil, validationError(description + " host is invalid")
			}
			host = strings.ToLower(mdns.Fqdn(ascii))
		}
		endpoint := net.JoinHostPort(host, strconv.FormatUint(parsedPort, 10))
		if _, exists := seen[endpoint]; exists {
			continue
		}
		seen[endpoint] = struct{}{}
		endpoints = append(endpoints, endpoint)
	}
	if len(endpoints) > 16 {
		return nil, validationError("a zone may have at most 16 " + description)
	}
	return endpoints, nil
}

// ImportZone validates a complete BIND zone before atomically creating its
// pending zone and records. Ownership must still be verified before serving.
func (s *Service) ImportZone(ctx context.Context, orgID, actorID int64, in ZoneInput, inputs []RecordInput) (model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.Zone{}, err
	}
	zone, err := zoneDefaults(in)
	if err != nil {
		return model.Zone{}, err
	}
	zone.OrgID = orgID
	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return model.Zone{}, err
	}
	if s.cipher == nil {
		return model.Zone{}, errors.New("service: encryption cipher is required for zone verification")
	}
	zone.VerificationToken = token
	zone.VerificationTokenHash = security.HashToken(token)
	zone.VerificationTokenEncrypted, err = s.cipher.EncryptString(token)
	if err != nil {
		return model.Zone{}, err
	}

	records := make([]model.Record, 0, len(inputs))
	for _, input := range inputs {
		record, validateErr := validateRecord(zone, input)
		if validateErr != nil {
			return model.Zone{}, validateErr
		}
		records = append(records, record)
	}

	created, err := s.store.ImportZone(ctx, zone, records, actorID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventZoneCreated, model.ActorUser, actorID, created.ID,
		map[string]any{"name": created.Name, "status": created.Status, "imported_records": len(records)})
	created.VerificationToken = token
	return created, nil
}

// ListZones returns the zones visible to a member of the requested org.
func (s *Service) ListZones(ctx context.Context, orgID, actorID int64) ([]model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	zones, err := s.store.ListOrgZones(ctx, orgID)
	return zones, mapStoreErr(err)
}

// ListZonesPage returns one visible zone page and the organization total.
func (s *Service) ListZonesPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.Zone, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	zones, total, err := s.store.ListOrgZonesPage(ctx, orgID, limit, offset)
	return zones, total, mapStoreErr(err)
}

// Zone returns one zone visible to a member of the requested org.
func (s *Service) Zone(ctx context.Context, orgID, actorID, zoneID int64) (model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.Zone{}, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	return zone, mapStoreErr(err)
}

// CreateZone creates an inactive zone and returns a one-time DNS ownership
// challenge. It cannot answer queries until VerifyZone succeeds.
func (s *Service) CreateZone(ctx context.Context, orgID, actorID int64, in ZoneInput) (model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.Zone{}, err
	}
	zone, err := zoneDefaults(in)
	if err != nil {
		return model.Zone{}, err
	}
	zone.OrgID = orgID
	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return model.Zone{}, err
	}
	zone.VerificationToken = token
	zone.VerificationTokenHash = security.HashToken(token)
	if s.cipher == nil {
		return model.Zone{}, errors.New("service: encryption cipher is required for zone verification")
	}
	zone.VerificationTokenEncrypted, err = s.cipher.EncryptString(token)
	if err != nil {
		return model.Zone{}, err
	}
	created, err := s.store.CreateZone(ctx, zone, actorID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventZoneCreated, model.ActorUser, actorID, created.ID,
		map[string]any{"name": created.Name, "status": created.Status})
	created.VerificationToken = token
	return created, nil
}

// ZoneVerificationInstructions returns the TXT proof for an unverified zone
// to a caller allowed to manage zones in the owning organization.
func (s *Service) ZoneVerificationInstructions(ctx context.Context, orgID, actorID, zoneID int64) (VerificationRecord, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return VerificationRecord{}, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return VerificationRecord{}, mapStoreErr(err)
	}
	if zone.Status != model.VerificationPending || s.cipher == nil {
		return VerificationRecord{}, ErrNotFound
	}
	encrypted, err := s.store.ZoneVerificationTokenEncrypted(ctx, orgID, zoneID)
	if err != nil {
		return VerificationRecord{}, mapStoreErr(err)
	}
	if encrypted == "" {
		return VerificationRecord{}, ErrNotFound
	}
	token, err := s.cipher.DecryptString(encrypted)
	if err != nil {
		return VerificationRecord{}, err
	}
	return VerificationRecord{
		Name:  VerificationPrefix + zone.Name,
		Type:  "TXT",
		Value: token,
	}, nil
}

// VerifyZone checks the TXT ownership challenge before activating service.
func (s *Service) VerifyZone(ctx context.Context, orgID, actorID, zoneID int64) (model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.Zone{}, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	hash, err := s.store.ZoneVerificationHash(ctx, orgID, zoneID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	name := VerificationPrefix + zone.Name
	values, err := s.resolver.LookupTXT(ctx, name)
	if err != nil {
		return model.Zone{}, validationError("ownership TXT record could not be verified")
	}
	verified := false
	for _, value := range values {
		if security.VerifyTokenHash(strings.TrimSpace(value), hash) {
			verified = true
		}
	}
	if !verified {
		return model.Zone{}, validationError("ownership TXT record does not match the challenge")
	}
	if err := s.ensureDefaultDNSSECKey(ctx, orgID, actorID, zone); err != nil {
		return model.Zone{}, err
	}
	if err := s.store.VerifyZone(ctx, orgID, zoneID); err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	zone, err = s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventZoneVerified, model.ActorUser, actorID, zoneID,
		map[string]any{"name": zone.Name})
	return zone, nil
}

// UpdateZone applies supplied administrative settings to an org-owned zone.
func (s *Service) UpdateZone(ctx context.Context, orgID, actorID, zoneID int64, in ZoneInput) (model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.Zone{}, err
	}
	current, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	in.Name = current.Name
	if in.Kind == "" {
		in.Kind = current.Kind
	}
	if in.View == "" {
		in.View = current.View
	}
	if in.SerialPolicy == "" {
		in.SerialPolicy = current.SerialPolicy
	}
	if in.Serial == 0 {
		in.Serial = current.Serial
	}
	if in.MName == "" {
		in.MName = current.MName
	}
	if in.RName == "" {
		in.RName = current.RName
	}
	if in.Refresh == 0 {
		in.Refresh = current.Refresh
	}
	if in.Retry == 0 {
		in.Retry = current.Retry
	}
	if in.Expire == 0 {
		in.Expire = current.Expire
	}
	if in.MinimumTTL == 0 {
		in.MinimumTTL = current.MinimumTTL
	}
	if in.SOATTL == 0 {
		in.SOATTL = current.SOATTL
	}
	if in.SOAComment == "" {
		in.SOAComment = current.SOAComment
	}
	if in.DefaultTTL == 0 {
		in.DefaultTTL = current.DefaultTTL
	}
	if in.Primaries == nil {
		in.Primaries = append([]string(nil), current.Primaries...)
	}
	if in.AlsoNotify == nil {
		in.AlsoNotify = append([]string(nil), current.AlsoNotify...)
	}
	updated, err := zoneDefaults(in)
	if err != nil {
		return model.Zone{}, err
	}
	updated.ID, updated.OrgID, updated.Status = current.ID, current.OrgID, current.Status
	if err := s.store.UpdateZone(ctx, updated, actorID); err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventZoneUpdated, model.ActorUser, actorID, zoneID,
		map[string]any{"name": zone.Name})
	return zone, nil
}

// DeleteZone removes an org-owned zone and its dependent DNS records.
func (s *Service) DeleteZone(ctx context.Context, orgID, actorID, zoneID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteZone(ctx, orgID, zoneID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventZoneDeleted, model.ActorUser, actorID, zoneID,
		map[string]any{"name": zone.Name})
	return nil
}

// ListZoneRecords returns the records in a zone the caller may read.
func (s *Service) ListZoneRecords(ctx context.Context, orgID, actorID, zoneID int64) ([]model.Record, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	if _, err := s.store.ZoneByID(ctx, orgID, zoneID); err != nil {
		return nil, mapStoreErr(err)
	}
	records, err := s.store.ListZoneRecords(ctx, orgID, zoneID)
	return records, mapStoreErr(err)
}

// ListZoneRecordsPage returns one bounded visible record page and total.
func (s *Service) ListZoneRecordsPage(ctx context.Context, orgID, actorID, zoneID int64, limit, offset int) ([]model.Record, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	if _, err := s.store.ZoneByID(ctx, orgID, zoneID); err != nil {
		return nil, 0, mapStoreErr(err)
	}
	records, total, err := s.store.ListZoneRecordsPage(ctx, orgID, zoneID, limit, offset)
	return records, total, mapStoreErr(err)
}

func validateRecord(zone model.Zone, in RecordInput) (model.Record, error) {
	typ := strings.ToUpper(strings.TrimSpace(in.Type))
	if !validRecordType(typ) {
		return model.Record{}, validationError("record type is invalid")
	}
	class := strings.ToUpper(strings.TrimSpace(in.Class))
	if class == "" {
		class = "IN"
	}
	if class != "IN" {
		return model.Record{}, validationError("record class must be IN")
	}
	ownerInput := strings.TrimSpace(in.Name)
	var owner string
	if ownerInput == "" || ownerInput == "@" {
		owner = zone.Name
	} else if strings.HasSuffix(ownerInput, ".") {
		owner = strings.ToLower(ownerInput)
	} else {
		owner = strings.ToLower(mdns.Fqdn(ownerInput + "." + strings.TrimSuffix(zone.Name, ".")))
	}
	owner, err := idna.Lookup.ToASCII(owner)
	if err != nil || !mdns.IsSubDomain(zone.Name, owner) {
		return model.Record{}, validationError("record name must be inside the zone")
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = zone.DefaultTTL
	}
	rdata := strings.TrimSpace(in.RData)
	if rdata == "" {
		return model.Record{}, validationError("record data is required")
	}
	if _, err := mdns.NewRR(fmt.Sprintf("%s %d %s %s %s", owner, ttl, class, typ, rdata)); err != nil {
		return model.Record{}, validationError("record data is invalid for its type")
	}
	healthy := true
	if in.Healthy != nil {
		healthy = *in.Healthy
	}
	disabled := false
	if in.Disabled != nil {
		disabled = *in.Disabled
	}
	return model.Record{
		OrgID: zone.OrgID, ZoneID: zone.ID, Name: owner, Type: typ,
		Class: class, TTL: ttl, RData: rdata, Priority: in.Priority,
		Weight: in.Weight, GeoScope: strings.TrimSpace(in.GeoScope),
		Healthy: healthy, Disabled: disabled, Comment: in.Comment,
	}, nil
}

func validRecordType(typ string) bool {
	if _, ok := mdns.StringToType[typ]; ok {
		return true
	}
	if !strings.HasPrefix(typ, "TYPE") {
		return false
	}
	_, err := strconv.ParseUint(strings.TrimPrefix(typ, "TYPE"), 10, 16)
	return err == nil
}

// CreateZoneRecord validates and adds a record to a zone the caller may edit.
func (s *Service) CreateZoneRecord(ctx context.Context, orgID, actorID, zoneID int64, in RecordInput) (model.Record, error) {
	allowed, err := s.CanEditZone(ctx, orgID, actorID, zoneID)
	if err != nil {
		return model.Record{}, err
	}
	if !allowed {
		return model.Record{}, ErrForbidden
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Record{}, mapStoreErr(err)
	}
	record, err := validateRecord(zone, in)
	if err != nil {
		return model.Record{}, err
	}
	created, err := s.store.CreateRecord(ctx, record, actorID)
	if err != nil {
		return model.Record{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventRecordCreated, model.ActorUser, actorID, created.ID,
		map[string]any{"zone_id": zoneID, "name": created.Name, "type": created.Type})
	return created, nil
}

// ZoneRecord reads one org-scoped record.
func (s *Service) ZoneRecord(ctx context.Context, orgID, actorID, zoneID, recordID int64) (model.Record, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.Record{}, err
	}
	record, err := s.store.RecordByID(ctx, orgID, zoneID, recordID)
	return record, mapStoreErr(err)
}

// UpdateZoneRecord applies supplied editable fields to an existing record.
func (s *Service) UpdateZoneRecord(ctx context.Context, orgID, actorID, zoneID, recordID int64, in RecordInput) (model.Record, error) {
	allowed, err := s.CanEditZone(ctx, orgID, actorID, zoneID)
	if err != nil {
		return model.Record{}, err
	}
	if !allowed {
		return model.Record{}, ErrForbidden
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Record{}, mapStoreErr(err)
	}
	current, err := s.store.RecordByID(ctx, orgID, zoneID, recordID)
	if err != nil {
		return model.Record{}, mapStoreErr(err)
	}
	if in.Name == "" {
		in.Name = current.Name
	}
	if in.Type == "" {
		in.Type = current.Type
	}
	if in.Class == "" {
		in.Class = current.Class
	}
	if in.TTL == 0 {
		in.TTL = current.TTL
	}
	if in.RData == "" {
		in.RData = current.RData
	}
	if in.Priority == 0 {
		in.Priority = current.Priority
	}
	if in.Weight == 0 {
		in.Weight = current.Weight
	}
	if in.GeoScope == "" {
		in.GeoScope = current.GeoScope
	}
	if in.Comment == "" {
		in.Comment = current.Comment
	}
	if in.Healthy == nil {
		in.Healthy = &current.Healthy
	}
	if in.Disabled == nil {
		in.Disabled = &current.Disabled
	}
	record, err := validateRecord(zone, in)
	if err != nil {
		return model.Record{}, err
	}
	record.ID = recordID
	if err := s.store.UpdateRecord(ctx, orgID, record, actorID); err != nil {
		return model.Record{}, mapStoreErr(err)
	}
	updated, err := s.store.RecordByID(ctx, orgID, zoneID, recordID)
	if err != nil {
		return model.Record{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventRecordUpdated, model.ActorUser, actorID, recordID,
		map[string]any{"zone_id": zoneID, "name": updated.Name, "type": updated.Type})
	return updated, nil
}

// DeleteZoneRecord removes one record when the caller may edit its zone.
func (s *Service) DeleteZoneRecord(ctx context.Context, orgID, actorID, zoneID, recordID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return err
	}
	if _, err := s.store.RecordByID(ctx, orgID, zoneID, recordID); err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteRecord(ctx, orgID, zoneID, recordID, actorID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventRecordDeleted, model.ActorUser, actorID, recordID,
		map[string]any{"zone_id": zoneID})
	return nil
}

// ZoneHistory returns the immutable versions for a zone visible to an org member.
func (s *Service) ZoneHistory(ctx context.Context, orgID, actorID, zoneID int64) ([]model.ZoneVersion, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	versions, err := s.store.ListZoneVersions(ctx, orgID, zoneID)
	return versions, mapStoreErr(err)
}

// ZoneHistoryPage returns one bounded visible history page and total.
func (s *Service) ZoneHistoryPage(ctx context.Context, orgID, actorID, zoneID int64, limit, offset int) ([]model.ZoneVersion, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	if _, err := s.store.ZoneByID(ctx, orgID, zoneID); err != nil {
		return nil, 0, mapStoreErr(err)
	}
	versions, total, err := s.store.ListZoneVersionsPage(ctx, orgID, zoneID, limit, offset)
	return versions, total, mapStoreErr(err)
}

// ZoneVersion returns one historical version after checking organization membership.
func (s *Service) ZoneVersion(ctx context.Context, orgID, actorID, zoneID, versionID int64) (model.ZoneVersion, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.ZoneVersion{}, err
	}
	version, err := s.store.ZoneVersion(ctx, orgID, zoneID, versionID)
	return version, mapStoreErr(err)
}

// RestoreZoneVersion replaces the zone's BIND content with a saved version.
// Owner and Admin roles may restore; member and per-zone editor grants may not.
func (s *Service) RestoreZoneVersion(ctx context.Context, orgID, actorID, zoneID, versionID int64) (model.Zone, error) {
	access, err := s.Access(ctx, orgID, actorID)
	if err != nil {
		return model.Zone{}, err
	}
	if access.Role != user.RoleOwner && access.Role != user.RoleAdmin {
		return model.Zone{}, ErrForbidden
	}
	current, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	version, err := s.store.ZoneVersion(ctx, orgID, zoneID, versionID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	restored, records, err := parseZoneVersion(current, version.Content)
	if err != nil {
		return model.Zone{}, err
	}
	if err := s.store.RestoreZoneContent(ctx, restored, records, actorID); err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, store.EventZoneVersionRestored, model.ActorUser, actorID, zoneID,
		map[string]any{"zone_id": zoneID, "source_version_id": versionID})
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	return zone, mapStoreErr(err)
}

func parseZoneVersion(current model.Zone, content string) (model.Zone, []model.Record, error) {
	lines := strings.Split(content, "\n")
	if len(lines) < 3 {
		return model.Zone{}, nil, ErrValidation
	}
	originFields := strings.Fields(strings.TrimSpace(lines[0]))
	if len(originFields) != 2 || !strings.EqualFold(mdns.Fqdn(originFields[1]), current.Name) || !strings.EqualFold(originFields[0], "$ORIGIN") {
		return model.Zone{}, nil, ErrValidation
	}
	restored := current
	if ttl, ok := zoneVersionDefaultTTL(lines); ok {
		restored.DefaultTTL = ttl
	}
	parser := mdns.NewZoneParser(strings.NewReader(content), current.Name, "")
	parser.SetIncludeAllowed(false)
	records := make([]model.Record, 0)
	soaFound := false
	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		header := rr.Header()
		if header.Class != mdns.ClassINET || !mdns.IsSubDomain(current.Name, strings.ToLower(header.Name)) {
			return model.Zone{}, nil, ErrValidation
		}
		if soa, isSOA := rr.(*mdns.SOA); isSOA {
			if soaFound || !strings.EqualFold(header.Name, current.Name) {
				return model.Zone{}, nil, ErrValidation
			}
			soaFound = true
			restored.MName, restored.RName = soa.Ns, soa.Mbox
			restored.Refresh, restored.Retry, restored.Expire = soa.Refresh, soa.Retry, soa.Expire
			restored.MinimumTTL = soa.Minttl
			restored.SOATTL = soa.Hdr.Ttl
			restored.SOAComment = NormalizeBINDComment(parser.Comment())
			continue
		}
		fields := splitBindFields(rr.String())
		if len(fields) < 5 {
			return model.Zone{}, nil, ErrValidation
		}
		typeName, ok := mdns.TypeToString[header.Rrtype]
		if !ok {
			typeName = fmt.Sprintf("TYPE%d", header.Rrtype)
		}
		input := RecordInput{
			Name: header.Name, Type: typeName, Class: mdns.ClassToString[header.Class],
			TTL: header.Ttl, RData: strings.Join(fields[4:], " "), Comment: NormalizeBINDComment(parser.Comment()),
		}
		record, validateErr := validateRecord(restored, input)
		if validateErr != nil {
			return model.Zone{}, nil, validateErr
		}
		records = append(records, record)
	}
	if parser.Err() != nil || !soaFound {
		return model.Zone{}, nil, ErrValidation
	}
	return restored, records, nil
}

func splitBindFields(value string) []string {
	fields := make([]string, 0, 8)
	var field strings.Builder
	inQuotes, escaped := false, false
	flush := func() {
		if field.Len() > 0 {
			fields = append(fields, field.String())
			field.Reset()
		}
	}
	for _, char := range value {
		if escaped {
			field.WriteRune(char)
			escaped = false
			continue
		}
		if char == '\\' {
			field.WriteRune(char)
			escaped = true
			continue
		}
		if char == '"' {
			field.WriteRune(char)
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (char == ' ' || char == '\t' || char == '\r' || char == '\n') {
			flush()
			continue
		}
		field.WriteRune(char)
	}
	flush()
	return fields
}

func zoneVersionDefaultTTL(lines []string) (uint32, bool) {
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(strings.SplitN(line, ";", 2)[0]))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "$TTL") {
			continue
		}
		rr, err := mdns.NewRR("ttl.example. " + fields[1] + " IN A 192.0.2.1")
		if err != nil {
			return 0, false
		}
		return rr.Header().Ttl, true
	}
	return 0, false
}
