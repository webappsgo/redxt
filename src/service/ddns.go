package service

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// DDNSHostDetails combines safe host metadata with its bounded update history.
type DDNSHostDetails struct {
	Host    model.DDNSHost     `json:"host"`
	Updates []model.DDNSUpdate `json:"updates"`
}

// DDNSHostPatch contains editable parking and host-record settings.
type DDNSHostPatch struct {
	Parked       *bool
	ParkingPage  *string
	MXExchange   *string
	MXPreference *uint32
	CNAMEAlias   *string
}

// CreateDDNSHostInput describes a requested hostname and its DNS TTL.
type CreateDDNSHostInput struct {
	Hostname     string
	TTL          uint32
	MXExchange   string
	MXPreference uint32
	CNAMEAlias   string
}

// CreatedDDNSHost includes the one-time credential used to update this host.
type CreatedDDNSHost struct {
	Host       model.DDNSHost `json:"host"`
	Credential string         `json:"credential"`
}

// DDNSUpdateInput contains the address and TXT changes presented by a client.
type DDNSUpdateInput struct {
	Hostname string
	IPv4     *string
	IPv6     *string
	TXT      *string
	Clear    bool
	ClientIP string
	Protocol string
}

// DDNSUpdateResult reports the resulting host values without exposing its credential.
type DDNSUpdateResult struct {
	Hostname string `json:"hostname"`
	IPv4     string `json:"ipv4,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
	TXT      string `json:"txt,omitempty"`
	Updated  bool   `json:"updated"`
}

const EventDDNSHostUpdated = "ddns.host_updated"
const EventDDNSHostCreated = "ddns.host_created"
const EventDDNSHostDeleted = "ddns.host_deleted"

// ApplyDDNSUpdateWithToken verifies a host-scoped token and updates only the
// hostname encoded in that token. A protocol may send either the full host or
// its relative name beneath the parent zone.
func (s *Service) ApplyDDNSUpdateWithToken(ctx context.Context, credential, hostname string, in DDNSUpdateInput) (DDNSUpdateResult, error) {
	auth, err := s.AuthenticateToken(ctx, credential)
	if err != nil {
		return DDNSUpdateResult{}, ErrInvalidCredentials
	}
	const capabilityPrefix = "ddns:update:"
	if auth.Token.OwnerType != string(security.OwnerUser) ||
		!strings.HasPrefix(auth.Token.Capability, capabilityPrefix) ||
		(auth.Scope != security.ScopeGlobal && auth.Scope != security.ScopeReadWrite) ||
		!auth.Role.Can(user.PermRecordsWrite) {
		return DDNSUpdateResult{}, ErrInvalidCredentials
	}
	hostID, err := strconv.ParseInt(strings.TrimPrefix(auth.Token.Capability, capabilityPrefix), 10, 64)
	if err != nil || hostID < 1 {
		return DDNSUpdateResult{}, ErrInvalidCredentials
	}
	host, err := s.store.DDNSHostByOwner(ctx, auth.Token.OwnerID, hostID)
	if err != nil {
		return DDNSUpdateResult{}, ErrInvalidCredentials
	}
	if supplied := strings.TrimSpace(hostname); supplied != "" {
		zone, zoneErr := s.store.ZoneByID(ctx, host.OrgID, host.ZoneID)
		if zoneErr != nil {
			return DDNSUpdateResult{}, mapStoreErr(zoneErr)
		}
		suppliedName := strings.ToLower(strings.TrimSuffix(supplied, "."))
		if strings.Contains(suppliedName, ".") {
			normalizedName, nameErr := normalizeZoneName(suppliedName)
			if nameErr != nil {
				return DDNSUpdateResult{}, validationError("hostname does not match the host credential")
			}
			suppliedName = strings.TrimSuffix(normalizedName, ".")
		}
		fullName := strings.TrimSuffix(host.Hostname, ".")
		parent := strings.TrimSuffix(zone.Name, ".")
		relativeName := strings.TrimSuffix(fullName, "."+parent)
		if suppliedName != fullName && suppliedName != relativeName {
			return DDNSUpdateResult{}, validationError("hostname does not match the host credential")
		}
	}
	in.Hostname = host.Hostname
	return s.ApplyDDNSUpdate(ctx, auth.Token.OwnerID, hostID, in)
}

// DDNSHosts lists dynamic DNS hosts visible to an organization member.
func (s *Service) DDNSHosts(ctx context.Context, orgID, actorID int64) ([]model.DDNSHost, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	hosts, err := s.store.ListDDNSHosts(ctx, orgID)
	return hosts, mapStoreErr(err)
}

// DDNSHostsPage returns a bounded page of hosts visible to an organization member.
func (s *Service) DDNSHostsPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.DDNSHost, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	hosts, total, err := s.store.ListDDNSHostsPage(ctx, orgID, limit, offset)
	return hosts, total, mapStoreErr(err)
}

// DDNSHost returns organization-scoped metadata and recent update history.
func (s *Service) DDNSHost(ctx context.Context, orgID, actorID, hostID int64) (DDNSHostDetails, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return DDNSHostDetails{}, err
	}
	host, err := s.store.DDNSHostByID(ctx, orgID, hostID)
	if err != nil {
		return DDNSHostDetails{}, mapStoreErr(err)
	}
	updates, err := s.store.ListDDNSUpdates(ctx, orgID, hostID)
	if err != nil {
		return DDNSHostDetails{}, mapStoreErr(err)
	}
	return DDNSHostDetails{Host: host, Updates: updates}, nil
}

// CreateDDNSHost registers a hostname under an operator-designated active
// parent zone and returns its host-scoped bearer credential once.
func (s *Service) CreateDDNSHost(ctx context.Context, orgID, actorID int64, in CreateDDNSHostInput) (CreatedDDNSHost, error) {
	access, err := s.require(ctx, orgID, actorID, user.PermRecordsWrite)
	if err != nil {
		return CreatedDDNSHost{}, err
	}
	hostname, relative, parent, err := normalizeDDNSHostname(in.Hostname, s.config.Server.Features.DDNS.ParentZones)
	if err != nil {
		return CreatedDDNSHost{}, err
	}
	mxExchange, err := normalizeDDNSMXExchange(in.MXExchange)
	if err != nil {
		return CreatedDDNSHost{}, err
	}
	if in.MXPreference > 65535 || (mxExchange == "" && in.MXPreference != 0) {
		return CreatedDDNSHost{}, validationError("MX preference must be between 0 and 65535 and requires an MX exchange")
	}
	cnameAlias, err := normalizeDDNSCNAMEAlias(in.CNAMEAlias, hostname, s.config.Server.Features.DDNS.ParentZones)
	if err != nil {
		return CreatedDDNSHost{}, err
	}
	zoneName := parent + "."
	zone, err := s.store.ActiveDDNSParentZone(ctx, zoneName)
	if err != nil {
		return CreatedDDNSHost{}, mapStoreErr(err)
	}
	if zone.OrgID != orgID {
		return CreatedDDNSHost{}, ErrNotFound
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = 60
	}
	credential, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		return CreatedDDNSHost{}, err
	}
	token := model.Token{
		OwnerType: string(security.OwnerUser), OwnerID: actorID,
		Hash: security.HashToken(credential), Prefix: security.TokenPrefixDisplay(credential),
		Last4: security.TokenLast4(credential), Scope: string(security.ScopeGlobal),
		Role: string(access.Role), OrgID: orgID, ZoneID: zone.ID,
	}
	host, _, err := s.store.CreateDDNSHost(ctx, model.DDNSHost{
		OrgID: orgID, UserID: actorID, ZoneID: zone.ID, Hostname: hostname, TTL: ttl,
		MXExchange: mxExchange, MXPreference: uint16(in.MXPreference), CNAMEAlias: cnameAlias,
	}, token, s.config.Server.Features.DDNS.MaxHostsPerUser)
	if errors.Is(err, store.ErrDDNSHostLimit) {
		return CreatedDDNSHost{}, ErrQuotaExceeded
	}
	if err != nil {
		return CreatedDDNSHost{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, EventDDNSHostCreated, model.ActorUser, actorID, host.ID,
		map[string]any{"hostname": hostname, "zone_id": zone.ID, "relative_name": relative, "mx_exchange": mxExchange, "mx_preference": in.MXPreference, "cname_alias": cnameAlias})
	return CreatedDDNSHost{Host: host, Credential: credential}, nil
}

func normalizeDDNSMXExchange(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if value == "." {
		return value, nil
	}
	name, err := normalizeZoneName(value)
	if err != nil {
		return "", validationError("MX exchange must be a valid DNS name")
	}
	return name, nil
}

func normalizeDDNSCNAMEAlias(raw, hostname string, parentZones []string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	alias, _, aliasParent, err := normalizeDDNSHostname(value, parentZones)
	if err != nil {
		return "", err
	}
	hostName, _, hostParent, err := normalizeDDNSHostname(hostname, parentZones)
	if err != nil {
		return "", err
	}
	if alias == hostName || aliasParent != hostParent {
		return "", validationError("CNAME alias must be a different name beneath the same configured DDNS parent zone")
	}
	return alias, nil
}

func normalizeDDNSHostname(raw string, parentZones []string) (hostname, relative, parent string, err error) {
	if len(parentZones) == 0 {
		return "", "", "", ErrDisabled
	}
	name, err := normalizeZoneName(raw)
	if err != nil {
		return "", "", "", err
	}
	name = strings.TrimSuffix(name, ".")
	var selected string
	for _, configured := range parentZones {
		configured = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(configured)), ".")
		if (name == configured || strings.HasSuffix(name, "."+configured)) && len(configured) > len(selected) {
			selected = configured
		}
	}
	if selected == "" || name == selected {
		return "", "", "", validationError("hostname must be below an operator-designated DDNS parent zone")
	}
	relative = strings.TrimSuffix(name, "."+selected)
	for _, label := range strings.Split(relative, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || user.IsReservedName(label) {
			return "", "", "", validationError("hostname contains an invalid or reserved label")
		}
		for _, char := range label {
			if char != '-' && (char < '0' || char > '9') && (char < 'a' || char > 'z') {
				return "", "", "", validationError("hostname contains an invalid label")
			}
		}
	}
	return name + ".", relative, selected, nil
}

// DeleteDDNSHost removes an organization host; only Admins and Owners may do so.
func (s *Service) DeleteDDNSHost(ctx context.Context, orgID, actorID, hostID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return err
	}
	host, err := s.store.DDNSHostByID(ctx, orgID, hostID)
	if err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteDDNSHost(ctx, orgID, hostID, actorID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, EventDDNSHostDeleted, model.ActorUser, actorID, hostID,
		map[string]any{"hostname": host.Hostname})
	return nil
}

// ApplyDDNSUpdate accepts a host-scoped credential update after the transport
// has verified that the token capability names hostID.
func (s *Service) ApplyDDNSUpdate(ctx context.Context, actorID, hostID int64, in DDNSUpdateInput) (DDNSUpdateResult, error) {
	host, err := s.store.DDNSHostByOwner(ctx, actorID, hostID)
	if err != nil {
		return DDNSUpdateResult{}, mapStoreErr(err)
	}
	if _, err = s.require(ctx, host.OrgID, actorID, user.PermRecordsWrite); err != nil {
		return DDNSUpdateResult{}, err
	}
	normalized, err := normalizeZoneName(in.Hostname)
	if err != nil || normalized != host.Hostname {
		return DDNSUpdateResult{}, validationError("hostname does not match the host credential")
	}
	if in.Clear && (in.IPv4 != nil || in.IPv6 != nil || in.TXT != nil) {
		return DDNSUpdateResult{}, validationError("clear cannot be combined with address or TXT values")
	}
	ipv4, ipv6, txt := host.LastIPv4, host.LastIPv6, host.LastTXT
	if in.Clear {
		ipv4, ipv6, txt = "", "", ""
	} else {
		if in.IPv4 == nil && in.IPv6 == nil {
			if detected := net.ParseIP(strings.TrimSpace(in.ClientIP)); detected != nil {
				if v4 := detected.To4(); v4 != nil {
					ipv4 = v4.String()
				} else {
					ipv6 = detected.String()
				}
			}
		}
		if in.IPv4 != nil {
			ipv4, err = normalizeDDNSAddress(*in.IPv4, true)
			if err != nil {
				return DDNSUpdateResult{}, err
			}
		}
		if in.IPv6 != nil {
			ipv6, err = normalizeDDNSAddress(*in.IPv6, false)
			if err != nil {
				return DDNSUpdateResult{}, err
			}
		}
		if in.TXT != nil {
			if len([]byte(*in.TXT)) > 255 {
				return DDNSUpdateResult{}, validationError("TXT value exceeds 255 bytes")
			}
			txt = *in.TXT
		}
	}
	zone, err := s.store.ZoneByID(ctx, host.OrgID, host.ZoneID)
	if err != nil {
		return DDNSUpdateResult{}, mapStoreErr(err)
	}
	recordName := strings.TrimSuffix(host.Hostname, ".")
	parent := strings.TrimSuffix(zone.Name, ".")
	if !strings.HasSuffix(recordName, "."+parent) {
		return DDNSUpdateResult{}, ErrNotFound
	}
	owner := recordName + "."
	records := []model.Record{
		{OrgID: zone.OrgID, ZoneID: zone.ID, Name: owner, Type: "A", Class: "IN", TTL: host.TTL, RData: ipv4},
		{OrgID: zone.OrgID, ZoneID: zone.ID, Name: owner, Type: "AAAA", Class: "IN", TTL: host.TTL, RData: ipv6},
		{OrgID: zone.OrgID, ZoneID: zone.ID, Name: owner, Type: "TXT", Class: "IN", TTL: host.TTL},
	}
	if txt != "" {
		record, validateErr := validateRecord(zone, RecordInput{Name: owner, Type: "TXT", TTL: host.TTL, RData: strconv.Quote(txt)})
		if validateErr != nil {
			return DDNSUpdateResult{}, validateErr
		}
		records[2] = record
	}
	protocol := strings.TrimSpace(in.Protocol)
	if protocol == "" {
		protocol = "native"
	}
	changed := host.LastIPv4 != ipv4 || host.LastIPv6 != ipv6 || host.LastTXT != txt
	updated, err := s.store.ApplyDDNSHostUpdate(ctx, host.OrgID, actorID, hostID, actorID,
		ipv4, ipv6, txt, anonymizeDDNSClientIP(in.ClientIP), protocol, records)
	if errors.Is(err, store.ErrDDNSHostSuspended) {
		return DDNSUpdateResult{}, ErrForbidden
	}
	if err != nil {
		return DDNSUpdateResult{}, mapStoreErr(err)
	}
	s.audit(ctx, host.OrgID, EventDDNSHostUpdated, model.ActorUser, actorID, hostID,
		map[string]any{"protocol": protocol})
	return DDNSUpdateResult{Hostname: updated.Hostname, IPv4: updated.LastIPv4,
		IPv6: updated.LastIPv6, TXT: updated.LastTXT, Updated: changed}, nil
}

func normalizeDDNSAddress(raw string, ipv4 bool) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	ip := net.ParseIP(value)
	if ip == nil || (ipv4 && ip.To4() == nil) || (!ipv4 && ip.To4() != nil) {
		return "", validationError("address is invalid for its family")
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), nil
	}
	return ip.String(), nil
}

func anonymizeDDNSClientIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(56, 128)).String() + "/56"
}

// UpdateDDNSHost changes the host's parking settings for an organization editor.
func (s *Service) UpdateDDNSHost(ctx context.Context, orgID, actorID, hostID int64, patch DDNSHostPatch) (model.DDNSHost, error) {
	if patch.Parked == nil && patch.ParkingPage == nil && patch.MXExchange == nil && patch.MXPreference == nil && patch.CNAMEAlias == nil {
		return model.DDNSHost{}, validationError("at least one host setting is required")
	}
	if _, err := s.require(ctx, orgID, actorID, user.PermRecordsWrite); err != nil {
		return model.DDNSHost{}, err
	}
	current, err := s.store.DDNSHostByID(ctx, orgID, hostID)
	if err != nil {
		return model.DDNSHost{}, mapStoreErr(err)
	}
	parked, parkingPage := current.Parked, current.ParkingPage
	mxExchange, mxPreference := current.MXExchange, uint32(current.MXPreference)
	cnameAlias := current.CNAMEAlias
	if patch.Parked != nil {
		parked = *patch.Parked
	}
	if patch.ParkingPage != nil {
		parkingPage = *patch.ParkingPage
	}
	if patch.MXExchange != nil {
		mxExchange, err = normalizeDDNSMXExchange(*patch.MXExchange)
		if err != nil {
			return model.DDNSHost{}, err
		}
		if mxExchange == "" && patch.MXPreference == nil {
			mxPreference = 0
		}
	}
	if patch.MXPreference != nil {
		mxPreference = *patch.MXPreference
	}
	if patch.CNAMEAlias != nil {
		cnameAlias, err = normalizeDDNSCNAMEAlias(*patch.CNAMEAlias, current.Hostname, s.config.Server.Features.DDNS.ParentZones)
		if err != nil {
			return model.DDNSHost{}, err
		}
		if cnameAlias != "" {
			zone, zoneErr := s.store.ZoneByID(ctx, orgID, current.ZoneID)
			if zoneErr != nil {
				return model.DDNSHost{}, mapStoreErr(zoneErr)
			}
			_, _, aliasParent, aliasErr := normalizeDDNSHostname(cnameAlias, s.config.Server.Features.DDNS.ParentZones)
			if aliasErr != nil || aliasParent+"." != zone.Name {
				return model.DDNSHost{}, validationError("CNAME alias must be inside the host's parent zone")
			}
		}
	}
	if mxPreference > 65535 || (mxExchange == "" && mxPreference != 0) {
		return model.DDNSHost{}, validationError("MX preference must be between 0 and 65535 and requires an MX exchange")
	}
	if err := s.store.UpdateDDNSHostSettings(ctx, orgID, hostID, parked, parkingPage, mxExchange, cnameAlias, uint16(mxPreference), actorID); err != nil {
		return model.DDNSHost{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, EventDDNSHostUpdated, model.ActorUser, actorID, hostID,
		map[string]any{"parked": parked, "parking_page_changed": patch.ParkingPage != nil, "mx_exchange": mxExchange, "mx_preference": mxPreference, "cname_alias": cnameAlias})
	updated, err := s.store.DDNSHostByID(ctx, orgID, hostID)
	return updated, mapStoreErr(err)
}
