package service

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"

	"github.com/webappsgo/redxt/src/dhcpname"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
)

func parseOrgDHCPv4ClientFQDN(options map[byte][]byte) (string, *dhcpname.ClientFQDN, error) {
	if value, exists := options[dhcpv4.OptionClientFQDN]; exists {
		fqdn, err := dhcpname.ParseDHCPv4FQDN(value)
		if err != nil {
			return "", nil, err
		}
		return strings.TrimSuffix(fqdn.Name, "."), &fqdn, nil
	}
	if value, exists := options[dhcpv4.OptionHostName]; exists {
		name, err := dhcpname.ParseDHCPv4HostName(value)
		if err != nil {
			return "", nil, err
		}
		return name, nil, nil
	}
	return "", nil, nil
}

func parseOrgDHCPv6ClientFQDN(options []dhcpv6.Option, messageType byte) (string, *dhcpname.ClientFQDN, error) {
	var raw []byte
	count := 0
	for _, option := range options {
		if option.Code == dhcpv6.OptionClientFQDN {
			count++
			raw = option.Data
		}
	}
	if count == 0 {
		return "", nil, nil
	}
	if count != 1 || (messageType != dhcpv6.MessageSolicit && messageType != dhcpv6.MessageRequest &&
		messageType != dhcpv6.MessageRenew && messageType != dhcpv6.MessageRebind) {
		return "", nil, errors.New("service: DHCPv6 Client FQDN option is invalid for this message")
	}
	fqdn, err := dhcpname.ParseDHCPv6FQDN(raw)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSuffix(fqdn.Name, "."), &fqdn, nil
}

func dhcpv6OptionRequested(options []dhcpv6.Option, requested uint16) bool {
	var requestedOptions []byte
	seen := false
	for _, option := range options {
		if option.Code != dhcpv6.OptionRequest {
			continue
		}
		if seen {
			return false
		}
		seen = true
		requestedOptions = option.Data
	}
	if !seen || len(requestedOptions)%2 != 0 {
		return false
	}
	for offset := 0; offset < len(requestedOptions); offset += 2 {
		if binary.BigEndian.Uint16(requestedOptions[offset:offset+2]) == requested {
			return true
		}
	}
	return false
}

func orgDHCPv4ServerFQDN(client *dhcpname.ClientFQDN, scope store.OrgDHCPScope) ([]byte, error) {
	if client == nil {
		return nil, nil
	}
	flags, err := orgDHCPFQDNServerFlags(client, scope, orgDHCPv4FQDNFlagSet())
	if err != nil {
		return nil, err
	}
	return dhcpname.MarshalDHCPv4FQDN(dhcpname.ClientFQDN{
		Flags: flags, RCODE1: 255, RCODE2: 255, Name: client.Name,
	})
}

func appendOrgDHCPv4FQDN(reply *dhcpv4.Packet, client *dhcpname.ClientFQDN, scope store.OrgDHCPScope) error {
	encoded, err := orgDHCPv4ServerFQDN(client, scope)
	if err != nil || encoded == nil {
		return err
	}
	if reply.Options == nil {
		reply.Options = make(map[byte][]byte)
	}
	reply.Options[dhcpv4.OptionClientFQDN] = encoded
	return nil
}

func orgDHCPv6ServerFQDN(client *dhcpname.ClientFQDN, scope store.OrgDHCPScope) ([]byte, error) {
	if client == nil {
		return nil, nil
	}
	flags, err := orgDHCPFQDNServerFlags(client, scope, orgDHCPv6FQDNFlagSet())
	if err != nil {
		return nil, err
	}
	return dhcpname.MarshalDHCPv6FQDN(dhcpname.ClientFQDN{Flags: flags, Name: client.Name})
}

func appendOrgDHCPv6FQDN(reply *dhcpv6.Packet, client *dhcpname.ClientFQDN, scope store.OrgDHCPScope) error {
	encoded, err := orgDHCPv6ServerFQDN(client, scope)
	if err != nil || encoded == nil {
		return err
	}
	reply.Options = append(reply.Options, dhcpv6.Option{Code: dhcpv6.OptionClientFQDN, Data: encoded})
	return nil
}

type orgDHCPFQDNFlagSet struct {
	noUpdates byte
	encoding  byte
	override  byte
	server    byte
}

func orgDHCPv4FQDNFlagSet() orgDHCPFQDNFlagSet {
	return orgDHCPFQDNFlagSet{
		noUpdates: dhcpname.FlagNoUpdates, encoding: dhcpname.FlagEncoding,
		override: dhcpname.FlagOverride, server: dhcpname.FlagServer,
	}
}

func orgDHCPv6FQDNFlagSet() orgDHCPFQDNFlagSet {
	return orgDHCPFQDNFlagSet{
		noUpdates: dhcpname.DHCPv6FlagNoUpdates,
		override:  dhcpname.DHCPv6FlagOverride,
		server:    dhcpname.DHCPv6FlagServer,
	}
}

func orgDHCPFQDNServerFlags(client *dhcpname.ClientFQDN, scope store.OrgDHCPScope, flagSet orgDHCPFQDNFlagSet) (byte, error) {
	flags := client.Flags & flagSet.encoding
	var policy struct {
		Enabled       bool   `json:"enabled"`
		ForwardZoneID int64  `json:"forward_zone_id"`
		ReverseZoneID *int64 `json:"reverse_zone_id"`
		UpdateForward *bool  `json:"update_forward"`
		UpdateReverse *bool  `json:"update_reverse"`
	}
	if len(scope.DNSUpdatePolicy) > 0 {
		if err := json.Unmarshal(scope.DNSUpdatePolicy, &policy); err != nil {
			return 0, errors.New("service: DHCP scope DNS update policy is invalid")
		}
	}
	updateForward := policy.UpdateForward == nil || *policy.UpdateForward
	updateReverse := policy.ReverseZoneID != nil
	if policy.UpdateReverse != nil {
		updateReverse = *policy.UpdateReverse
	}
	serverUpdatesForward := policy.Enabled && policy.ForwardZoneID > 0 && updateForward
	serverUpdatesReverse := policy.Enabled && policy.ReverseZoneID != nil && updateReverse
	serverUpdates := serverUpdatesForward || serverUpdatesReverse
	if serverUpdatesForward {
		flags |= flagSet.server
	}
	if client.Flags&flagSet.server != flags&flagSet.server {
		flags |= flagSet.override
	}
	if client.Flags&flagSet.noUpdates != 0 && !serverUpdates {
		flags |= flagSet.noUpdates
	}
	return flags, nil
}
