package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// OrgZoneTransferEvent is a safe summary of one outbound NOTIFY attempt.
type OrgZoneTransferEvent struct {
	ID        int64     `json:"id,omitempty"`
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type zoneNotifyTarget struct {
	endpoint   string
	host       string
	port       string
	publicOnly bool
}

// AuthorizeTSIGZoneTransfer allows a live, zone-scoped TSIG key to transfer an
// active primary zone owned by the key's organization.
func AuthorizeTSIGZoneTransfer(ctx context.Context, data *store.Store, keyName, zoneName string, at time.Time) (bool, error) {
	if data == nil {
		return false, errors.New("service: DNS store is required for zone transfer authorization")
	}
	key, err := data.TSIGKeyByName(ctx, keyName)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	zone, err := data.ActiveZoneByName(ctx, key.OrgID, zoneName)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if zone.Kind != "primary" {
		return false, nil
	}
	return AuthorizeTSIGTransfer(key, zone.Name, at), nil
}

// AuthorizeZoneTransfer applies the BIND transfer ACL as an alternative to a
// zone-scoped TSIG transfer grant.
func AuthorizeZoneTransfer(ctx context.Context, data *store.Store, keyName, zoneName, peerIP string, at time.Time) (bool, error) {
	if data == nil {
		return false, errors.New("service: DNS store is required for zone transfer authorization")
	}
	if keyName != "" {
		allowed, err := AuthorizeTSIGZoneTransfer(ctx, data, keyName, zoneName, at)
		if err != nil || allowed {
			return allowed, err
		}
	}
	zone, err := data.ActiveZoneByNameGlobal(ctx, zoneName)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if zone.Kind != "primary" || !zoneTransferSourceAllowed(zone.AllowTransfer, peerIP) {
		return false, nil
	}
	return true, nil
}

func zoneTransferSourceAllowed(networks []string, peerIP string) bool {
	address, err := netip.ParseAddr(strings.TrimSpace(peerIP))
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, value := range networks {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

// AuthorizeTSIGSecondaryNotify accepts a zone-scoped transfer key only for
// the exact active, verified secondary zone it is allowed to transfer.
func AuthorizeTSIGSecondaryNotify(ctx context.Context, data *store.Store, keyName, zoneName string, at time.Time) (model.Zone, bool, error) {
	if data == nil {
		return model.Zone{}, false, errors.New("service: DNS store is required for secondary NOTIFY authorization")
	}
	key, err := data.TSIGKeyByName(ctx, keyName)
	if errors.Is(err, store.ErrNotFound) {
		return model.Zone{}, false, nil
	}
	if err != nil {
		return model.Zone{}, false, err
	}
	zone, err := data.ActiveZoneByName(ctx, key.OrgID, zoneName)
	if errors.Is(err, store.ErrNotFound) {
		return model.Zone{}, false, nil
	}
	if err != nil {
		return model.Zone{}, false, err
	}
	if zone.Kind != "secondary" || zone.VerifiedAt == nil || !AuthorizeTSIGTransfer(key, zone.Name, at) {
		return model.Zone{}, false, nil
	}
	return zone, true, nil
}

// AuthorizeTSIGTransfer checks whether a key grants an unrestricted transfer
// of the exact zone. Record-name and record-type scopes cannot limit an AXFR.
func AuthorizeTSIGTransfer(key model.TSIGKey, zoneName string, at time.Time) bool {
	if key.ID < 1 || key.Deprecated && !IsLegacyTSIGAlgorithm(key.Algorithm) || key.ACMEOnly || key.ExpiresAt != nil && !key.ExpiresAt.After(at) {
		return false
	}
	var grants []TSIGGrant
	if len(key.Grants) == 0 || json.Unmarshal(key.Grants, &grants) != nil {
		return false
	}
	for _, grant := range grants {
		if mdns.CanonicalName(grant.Zone) == mdns.CanonicalName(zoneName) &&
			hasZoneTransferAction(grant.Actions, "transfer") && len(grant.Names) == 0 && len(grant.Types) == 0 {
			return true
		}
	}
	return false
}

// OrgZoneTransfers reports the zone's transfer mode and its recent NOTIFY
// history.
func (s *Service) OrgZoneTransfers(ctx context.Context, orgID, actorID, zoneID int64) (map[string]any, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	entries, err := s.store.ListOrgZoneTransferAudit(ctx, orgID, zoneID, 500)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	history := make([]OrgZoneTransferEvent, 0)
	for _, entry := range entries {
		var detail struct {
			Target string `json:"target"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal([]byte(entry.Details), &detail) != nil {
			continue
		}
		history = append(history, OrgZoneTransferEvent{
			ID: entry.ID, Target: detail.Target, Status: detail.Status,
			Detail: detail.Detail, CreatedAt: entry.CreatedAt,
		})
	}
	status := "not_started"
	if len(history) > 0 {
		status = history[0].Status
	}
	transferMode := "unsupported"
	if zone.Kind == "primary" && zone.Status == "active" {
		transferMode = "tsig-required"
	}
	return map[string]any{
		"zone_id": zone.ID, "zone": zone.Name, "kind": zone.Kind,
		"serial": zone.Serial, "status": status, "axfr_ixfr": transferMode,
		"history": history,
	}, nil
}

// NotifyOrgZone sends TSIG-signed DNS NOTIFY messages to apex NS records and
// explicitly configured additional targets, then records every attempt.
func (s *Service) NotifyOrgZone(ctx context.Context, orgID, actorID, zoneID int64) (map[string]any, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return nil, err
	}
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if zone.Kind != "primary" || zone.Status != "active" {
		return nil, validationError("only active primary zones can send transfer notifications")
	}
	notifyCtx, cancelNotify := context.WithTimeout(ctx, 30*time.Second)
	defer cancelNotify()
	if s.cipher == nil {
		return nil, errors.New("service: encryption cipher is required for signed DNS notifications")
	}
	keyName, algorithm, secret, err := s.orgNotifyTSIG(ctx, orgID, zone.Name)
	if err != nil {
		return nil, err
	}
	records, err := s.store.ListZoneRecords(ctx, orgID, zoneID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	targets, err := zoneNotifyTargets(zone.Name, records, zone.AlsoNotify)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, validationError("zone has no apex NS records or additional NOTIFY targets")
	}

	results := make([]OrgZoneTransferEvent, 0, len(targets))
	allSucceeded := true
	client := &mdns.Client{Net: "udp", Timeout: 5 * time.Second, TsigSecret: map[string]string{keyName: secret}}
	for _, target := range targets {
		ips, lookupErr := resolveDNSIPs(notifyCtx, target.host, target.publicOnly)
		if lookupErr != nil {
			allSucceeded = false
			results = append(results, s.recordOrgNotify(ctx, orgID, actorID, zoneID, target.endpoint, "failed", lookupErr.Error()))
			continue
		}
		targetSucceeded := false
		var detail string
		for _, ip := range ips {
			attemptCtx, cancel := context.WithTimeout(notifyCtx, 5*time.Second)
			message := new(mdns.Msg)
			message.SetQuestion(mdns.Fqdn(zone.Name), mdns.TypeSOA)
			message.Opcode = mdns.OpcodeNotify
			message.SetTsig(keyName, algorithm, 300, s.clock().UTC().Unix())
			response, _, exchangeErr := client.ExchangeContext(attemptCtx, message, net.JoinHostPort(ip.String(), target.port))
			cancel()
			if exchangeErr != nil {
				detail = "DNS NOTIFY exchange failed"
				continue
			}
			if response == nil || response.Opcode != mdns.OpcodeNotify || response.Rcode != mdns.RcodeSuccess {
				detail = "DNS NOTIFY was not acknowledged successfully"
				continue
			}
			targetSucceeded = true
			break
		}
		status := "failed"
		if targetSucceeded {
			status, detail = "sent", ""
		} else {
			allSucceeded = false
		}
		results = append(results, s.recordOrgNotify(ctx, orgID, actorID, zoneID, target.endpoint, status, detail))
	}
	status := "sent"
	if !allSucceeded {
		status = "partial_failure"
	}
	if len(results) > 0 && !allSucceeded {
		allFailed := true
		for _, result := range results {
			if result.Status == "sent" {
				allFailed = false
				break
			}
		}
		if allFailed {
			status = "failed"
		}
	}
	return map[string]any{"zone_id": zoneID, "serial": zone.Serial, "status": status, "targets": results}, nil
}

func (s *Service) orgNotifyTSIG(ctx context.Context, orgID int64, zoneName string) (string, string, string, error) {
	keys, err := s.store.ListTSIGKeys(ctx, orgID)
	if err != nil {
		return "", "", "", mapStoreErr(err)
	}
	now := s.clock().UTC()
	for _, key := range keys {
		if key.Deprecated && !IsLegacyTSIGAlgorithm(key.Algorithm) || key.ExpiresAt != nil && !key.ExpiresAt.After(now) {
			continue
		}
		var grants []TSIGGrant
		if json.Unmarshal(key.Grants, &grants) != nil {
			continue
		}
		allowed := false
		for _, grant := range grants {
			if strings.EqualFold(mdns.Fqdn(grant.Zone), mdns.Fqdn(zoneName)) && hasZoneTransferAction(grant.Actions, "notify") {
				allowed = true
				break
			}
		}
		if !allowed {
			continue
		}
		secret, decryptErr := s.cipher.DecryptString(key.SecretEncrypted)
		if decryptErr != nil {
			return "", "", "", errors.New("service: could not decrypt TSIG key for zone notification")
		}
		keyName, nameErr := normalizeZoneName(key.Name)
		if nameErr != nil {
			continue
		}
		algorithm, ok := dnsTSIGAlgorithm(key.Algorithm)
		if !ok {
			continue
		}
		return keyName, algorithm, secret, nil
	}
	return "", "", "", validationError("zone has no active TSIG key granted to send notifications")
}

func hasZoneTransferAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}

func dnsTSIGAlgorithm(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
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

func zoneNameServerTargets(zoneName string, records []model.Record) ([]string, error) {
	zone := mdns.Fqdn(strings.ToLower(strings.TrimSuffix(zoneName, ".")))
	seen := make(map[string]bool)
	targets := make([]string, 0)
	for _, record := range records {
		if record.Disabled || !strings.EqualFold(strings.TrimSpace(record.Type), "NS") {
			continue
		}
		owner := strings.TrimSpace(record.Name)
		if owner != "@" && owner != "" && !strings.EqualFold(mdns.Fqdn(strings.TrimSuffix(owner, ".")), zone) {
			continue
		}
		resourceRecord, err := mdns.NewRR(fmt.Sprintf("%s 0 IN NS %s", zone, strings.TrimSpace(record.RData)))
		if err != nil {
			return nil, validationError("zone contains an invalid apex NS record")
		}
		ns, ok := resourceRecord.(*mdns.NS)
		if !ok {
			return nil, validationError("zone contains an invalid apex NS record")
		}
		target := mdns.Fqdn(strings.ToLower(ns.Ns))
		if !seen[target] {
			seen[target] = true
			targets = append(targets, target)
			if len(targets) > 32 {
				return nil, validationError("zone has more than 32 apex NS records")
			}
		}
	}
	return targets, nil
}

func zoneNotifyTargets(zoneName string, records []model.Record, configured []string) ([]zoneNotifyTarget, error) {
	nameservers, err := zoneNameServerTargets(zoneName, records)
	if err != nil {
		return nil, err
	}
	targets := make([]zoneNotifyTarget, 0, len(nameservers)+len(configured))
	seen := make(map[string]int, len(nameservers)+len(configured))
	add := func(host, port, label string, publicOnly bool) {
		identity := net.JoinHostPort(host, port)
		if index, exists := seen[identity]; exists {
			if !publicOnly {
				targets[index].endpoint = label
				targets[index].publicOnly = false
			}
			return
		}
		seen[identity] = len(targets)
		targets = append(targets, zoneNotifyTarget{
			endpoint: label, host: host, port: port, publicOnly: publicOnly,
		})
	}
	for _, nameserver := range nameservers {
		add(nameserver, "53", nameserver, true)
	}
	for _, endpoint := range configured {
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return nil, validationError("zone contains an invalid additional NOTIFY target")
		}
		add(host, port, endpoint, false)
	}
	if len(targets) > 48 {
		return nil, validationError("zone has more than 48 total NOTIFY targets")
	}
	return targets, nil
}

func resolvePublicDNSIPs(ctx context.Context, target string) ([]net.IP, error) {
	return resolveDNSIPs(ctx, target, true)
}

func resolveDNSIPs(ctx context.Context, target string, publicOnly bool) ([]net.IP, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var ips []net.IP
	if literal := net.ParseIP(strings.TrimSuffix(target, ".")); literal != nil {
		ips = []net.IP{literal}
	} else {
		addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, strings.TrimSuffix(target, "."))
		if err != nil {
			return nil, errors.New("nameserver address could not be resolved")
		}
		for _, address := range addresses {
			ips = append(ips, address.IP)
		}
	}
	usable := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if publicOnly && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			continue
		}
		usable = append(usable, ip)
		if len(usable) == 8 {
			break
		}
	}
	if len(usable) == 0 {
		if publicOnly {
			return nil, errors.New("nameserver has no public unicast address")
		}
		return nil, errors.New("additional NOTIFY target has no usable unicast address")
	}
	return usable, nil
}

func (s *Service) recordOrgNotify(ctx context.Context, orgID, actorID, zoneID int64, target, status, detail string) OrgZoneTransferEvent {
	createdAt := s.clock().UTC()
	s.audit(ctx, orgID, store.EventZoneTransferNotify, model.ActorUser, actorID, zoneID,
		map[string]any{"target": target, "status": status, "detail": detail})
	return OrgZoneTransferEvent{Target: target, Status: status, Detail: detail, CreatedAt: createdAt}
}
