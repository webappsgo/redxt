package dns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	mdns "github.com/miekg/dns"
)

const (
	maxBINDConfigSize   = 10 << 20
	maxBINDConfigTokens = 200000
	maxBINDConfigDepth  = 128
)

var errInvalidBINDConfig = errors.New("dns: invalid BIND configuration")

type BINDConfigReport struct {
	Zones              []BINDConfigZone    `json:"zones"`
	Keys               []BINDConfigKey     `json:"keys"`
	ACLs               []BINDConfigACL     `json:"acls"`
	Options            []string            `json:"options"`
	PermissiveSettings []string            `json:"permissive_settings"`
	Unmapped           []BINDConfigFinding `json:"unmapped"`
}

type BINDConfigZone struct {
	Name                     string                  `json:"name"`
	Kind                     string                  `json:"kind,omitempty"`
	File                     string                  `json:"file,omitempty"`
	Primaries                []string                `json:"primaries,omitempty"`
	PrimaryKeyNames          []string                `json:"primary_key_names,omitempty"`
	UpdateRules              []string                `json:"update_rules,omitempty"`
	UpdateKeyNames           []string                `json:"update_key_names,omitempty"`
	UpdatePolicyGrants       []BINDConfigUpdateGrant `json:"update_policy_grants,omitempty"`
	UpdatePolicyKeyNames     []string                `json:"update_policy_key_names,omitempty"`
	UpdateForwardingRules    []string                `json:"update_forwarding_rules,omitempty"`
	UpdateForwardingKeyNames []string                `json:"update_forwarding_key_names,omitempty"`
	TransferRules            []string                `json:"transfer_rules,omitempty"`
	TransferKeyNames         []string                `json:"transfer_key_names,omitempty"`
	TransferNetworks         []string                `json:"transfer_networks,omitempty"`
	PermissiveTransfer       bool                    `json:"permissive_transfer"`
	AlsoNotify               []string                `json:"also_notify,omitempty"`
	AlsoNotifyKeyNames       []string                `json:"also_notify_key_names,omitempty"`
	Notify                   string                  `json:"notify,omitempty"`
	HasUpdatePolicy          bool                    `json:"has_update_policy"`
	HasUnsupportedDirective  bool                    `json:"has_unsupported_directive"`
	SourceLine               int                     `json:"source_line"`
}

// BINDConfigUpdateGrant is a supported exact-name update-policy grant.
type BINDConfigUpdateGrant struct {
	KeyName string   `json:"key_name"`
	Name    string   `json:"name"`
	Types   []string `json:"types,omitempty"`
}

type BINDConfigKey struct {
	Name              string `json:"name"`
	Algorithm         string `json:"algorithm,omitempty"`
	CredentialPresent bool   `json:"credential_present"`
	SourceLine        int    `json:"source_line"`
}

type BINDConfigACL struct {
	Name       string   `json:"name"`
	Entries    []string `json:"entries"`
	SourceLine int      `json:"source_line"`
}

type BINDConfigFinding struct {
	Directive string `json:"directive"`
	Line      int    `json:"line"`
	Reason    string `json:"reason"`
}

type bindConfigToken struct {
	value  string
	line   int
	quoted bool
}

type bindConfigDirective struct {
	name     string
	args     []bindConfigToken
	children []bindConfigDirective
	line     int
}

// AnalyzeBINDConfig parses the supported named.conf structure without opening
// include files or returning credential material.
func AnalyzeBINDConfig(configuration []byte) (BINDConfigReport, error) {
	return AnalyzeBINDConfigWithCredentials(configuration, nil)
}

// AnalyzeBINDConfigWithCredentials reports parsed metadata and passes inline
// key credentials to a callback without retaining them in the returned report.
func AnalyzeBINDConfigWithCredentials(configuration []byte, onCredential func(name, algorithm, secret string)) (BINDConfigReport, error) {
	if len(configuration) == 0 || len(configuration) > maxBINDConfigSize {
		return BINDConfigReport{}, errInvalidBINDConfig
	}
	tokens, err := lexBINDConfig(configuration)
	if err != nil {
		return BINDConfigReport{}, err
	}
	directives, err := parseBINDConfig(tokens)
	if err != nil {
		return BINDConfigReport{}, err
	}
	report := BINDConfigReport{
		Zones:              []BINDConfigZone{},
		Keys:               []BINDConfigKey{},
		ACLs:               []BINDConfigACL{},
		Options:            []string{},
		PermissiveSettings: []string{},
		Unmapped:           []BINDConfigFinding{},
	}
	aclDefinitions := make(map[string][]bindConfigDirective)
	ambiguousACLs := make(map[string]bool)
	for _, directive := range directives {
		if directive.name != "acl" || len(directive.args) == 0 {
			continue
		}
		name := directive.args[0].value
		if _, exists := aclDefinitions[name]; exists {
			delete(aclDefinitions, name)
			ambiguousACLs[name] = true
			continue
		}
		if !ambiguousACLs[name] {
			aclDefinitions[name] = directive.children
		}
	}
	for _, directive := range directives {
		switch directive.name {
		case "zone":
			zone, findings := analyzeBINDZone(directive, aclDefinitions, ambiguousACLs)
			report.Zones = append(report.Zones, zone)
			report.Unmapped = append(report.Unmapped, findings...)
		case "key":
			key, findings, secret := analyzeBINDKey(directive)
			report.Keys = append(report.Keys, key)
			report.Unmapped = append(report.Unmapped, findings...)
			if onCredential != nil && secret != "" {
				onCredential(key.Name, key.Algorithm, secret)
			}
		case "acl":
			acl, findings := analyzeBINDACL(directive)
			report.ACLs = append(report.ACLs, acl)
			report.Unmapped = append(report.Unmapped, findings...)
		case "options":
			for _, option := range directive.children {
				report.Options = append(report.Options, option.name)
				permissiveSetting := permissiveBINDOption(option, aclDefinitions)
				if permissiveSetting != "" {
					report.PermissiveSettings = append(report.PermissiveSettings, permissiveSetting)
				}
				reason := "setting requires an explicit redxt configuration mapping"
				if permissiveSetting != "" {
					reason = "permissive setting requires explicit review and is never applied automatically"
				}
				report.Unmapped = append(report.Unmapped, BINDConfigFinding{
					Directive: "options." + option.name,
					Line:      option.line,
					Reason:    reason,
				})
			}
		case "include":
			report.Unmapped = append(report.Unmapped, BINDConfigFinding{
				Directive: directive.name,
				Line:      directive.line,
				Reason:    "include files are not read from the server filesystem",
			})
		case "logging", "controls":
			report.Unmapped = append(report.Unmapped, BINDConfigFinding{
				Directive: directive.name,
				Line:      directive.line,
				Reason:    "directive has no equivalent redxt runtime configuration",
			})
		default:
			report.Unmapped = append(report.Unmapped, BINDConfigFinding{
				Directive: directive.name,
				Line:      directive.line,
				Reason:    "directive is not supported by the migration analyzer",
			})
		}
	}
	validateBINDKeyReferences(&report)
	return report, nil
}

func validateBINDKeyReferences(report *BINDConfigReport) {
	declared := make(map[string]int, len(report.Keys))
	for _, key := range report.Keys {
		canonical := canonicalBINDKeyName(key.Name)
		declared[canonical]++
		if declared[canonical] == 2 {
			report.Unmapped = append(report.Unmapped, BINDConfigFinding{
				Directive: "key", Line: key.SourceLine,
				Reason: "duplicate key declarations are ambiguous and cannot be safely migrated",
			})
		}
	}
	for _, zone := range report.Zones {
		seen := make(map[string]bool)
		references := make([]string, 0, len(zone.PrimaryKeyNames)+len(zone.UpdateKeyNames)+len(zone.UpdatePolicyKeyNames)+len(zone.UpdateForwardingKeyNames)+len(zone.TransferKeyNames))
		references = append(references, zone.PrimaryKeyNames...)
		references = append(references, zone.UpdateKeyNames...)
		references = append(references, zone.UpdatePolicyKeyNames...)
		references = append(references, zone.UpdateForwardingKeyNames...)
		references = append(references, zone.TransferKeyNames...)
		references = append(references, zone.AlsoNotifyKeyNames...)
		for _, name := range references {
			canonical := canonicalBINDKeyName(name)
			if canonical == "" || seen[canonical] {
				continue
			}
			seen[canonical] = true
			if declared[canonical] == 0 {
				report.Unmapped = append(report.Unmapped, BINDConfigFinding{
					Directive: "zone.key-reference", Line: zone.SourceLine,
					Reason: "referenced TSIG key is not declared in this configuration; an unread include or separate credential may provide it",
				})
			}
		}
	}
}

func canonicalBINDKeyName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func analyzeBINDZone(directive bindConfigDirective, aclDefinitions map[string][]bindConfigDirective, ambiguousACLs map[string]bool) (BINDConfigZone, []BINDConfigFinding) {
	zone := BINDConfigZone{SourceLine: directive.line}
	if len(directive.args) > 0 {
		zone.Name = directive.args[0].value
	}
	var findings []BINDConfigFinding
	for _, child := range directive.children {
		values := bindConfigValues(child.args)
		switch child.name {
		case "type":
			if len(values) > 0 {
				switch strings.ToLower(values[0]) {
				case "master", "primary":
					zone.Kind = "primary"
				case "slave", "secondary":
					zone.Kind = "secondary"
				default:
					zone.HasUnsupportedDirective = true
					findings = append(findings, unmappedBIND(child, "zone type requires manual migration"))
				}
			}
		case "file":
			if len(child.args) > 0 {
				zone.File = child.args[0].value
			}
		case "masters", "primaries":
			endpoints, keyNames := bindMasterDetails(child.children)
			zone.Primaries = append(zone.Primaries, endpoints...)
			zone.PrimaryKeyNames = append(zone.PrimaryKeyNames, keyNames...)
		case "allow-update":
			zone.UpdateRules = append(zone.UpdateRules, bindConfigRules(child.children)...)
			keys, supported := bindConfigKeyRules(child.children)
			zone.UpdateKeyNames = append(zone.UpdateKeyNames, keys...)
			if !supported {
				zone.HasUnsupportedDirective = true
				findings = append(findings, unmappedBIND(child, "non-key update authorization rules cannot be safely recreated by migration"))
			} else if len(keys) == 0 {
				findings = append(findings, unmappedBIND(child, "deny-all update authorization is recognized but not applied by preview"))
			} else {
				findings = append(findings, unmappedBIND(child, "zone-wide key update grants are recreated by apply; verify the imported key before activation"))
			}
		case "allow-update-forwarding":
			rules := bindConfigRules(child.children)
			zone.UpdateRules = append(zone.UpdateRules, rules...)
			zone.UpdateForwardingRules = append(zone.UpdateForwardingRules, rules...)
			keys, supported := bindConfigKeyRules(child.children)
			zone.UpdateForwardingKeyNames = append(zone.UpdateForwardingKeyNames, keys...)
			if !supported {
				zone.HasUnsupportedDirective = true
				findings = append(findings, unmappedBIND(child, "non-key update-forwarding rules cannot be safely recreated by migration"))
			} else if len(keys) == 0 {
				findings = append(findings, unmappedBIND(child, "deny-all update-forwarding authorization is recognized but not applied by preview"))
			} else {
				findings = append(findings, unmappedBIND(child, "key-scoped update-forwarding grants are identified but not recreated by preview"))
			}
		case "allow-transfer":
			zone.TransferRules = append(zone.TransferRules, bindConfigRules(child.children)...)
			zone.PermissiveTransfer = bindACLContainsBroadGrant(child.children, aclDefinitions, make(map[string]bool), 0)
			keys, networks, supported := bindConfigTransferRules(child.children, aclDefinitions, ambiguousACLs)
			zone.TransferKeyNames = append(zone.TransferKeyNames, keys...)
			zone.TransferNetworks = append(zone.TransferNetworks, networks...)
			if !supported {
				zone.HasUnsupportedDirective = true
				findings = append(findings, unmappedBIND(child, "transfer authorization contains unsupported, negative, or unrestricted entries"))
			} else if len(keys) == 0 && len(networks) == 0 {
				findings = append(findings, unmappedBIND(child, "deny-all transfer authorization is recognized but not applied by preview"))
			} else if len(keys) > 0 {
				findings = append(findings, unmappedBIND(child, "key-scoped transfer grants are identified but not recreated by preview"))
			}
		case "also-notify":
			endpoints, keyNames := bindMasterDetails(child.children)
			zone.AlsoNotify = append(zone.AlsoNotify, endpoints...)
			zone.AlsoNotifyKeyNames = append(zone.AlsoNotifyKeyNames, keyNames...)
			if !bindNotifyKeyPolicySupported(keyNames, len(endpoints)) {
				zone.HasUnsupportedDirective = true
				findings = append(findings, unmappedBIND(child, "per-target NOTIFY keys differ and cannot be recreated by the zone's single notify credential"))
			}
		case "notify":
			if len(child.args) > 0 {
				zone.Notify = child.args[0].value
			}
			findings = append(findings, unmappedBIND(child, "notify behavior requires explicit review and is not recreated by migration"))
		case "update-policy":
			zone.HasUpdatePolicy = true
			grants, supported := bindUpdatePolicyGrants(child.children, zone.Name)
			if supported {
				zone.UpdatePolicyGrants = append(zone.UpdatePolicyGrants, grants...)
				for _, grant := range grants {
					zone.UpdatePolicyKeyNames = append(zone.UpdatePolicyKeyNames, grant.KeyName)
				}
			} else {
				zone.HasUnsupportedDirective = true
				findings = append(findings, unmappedBIND(child, "update-policy contains a rule that cannot be recreated with equivalent name and type scope"))
			}
		default:
			zone.HasUnsupportedDirective = true
			findings = append(findings, unmappedBIND(child, "zone directive is not mapped by the migration analyzer"))
		}
	}
	if zone.Kind == "" {
		zone.HasUnsupportedDirective = true
		findings = append(findings, BINDConfigFinding{
			Directive: "zone.type", Line: directive.line,
			Reason: "zone role is missing or unsupported; migration must not infer primary or secondary",
		})
	}
	if zone.Kind == "secondary" && len(zone.Primaries) == 0 {
		zone.HasUnsupportedDirective = true
		findings = append(findings, BINDConfigFinding{
			Directive: "zone.masters", Line: directive.line,
			Reason: "secondary zone has no explicit primary endpoints",
		})
	}
	return zone, findings
}

func bindUpdatePolicyGrants(directives []bindConfigDirective, zoneName string) ([]BINDConfigUpdateGrant, bool) {
	if len(directives) == 0 {
		return nil, false
	}
	grants := make([]BINDConfigUpdateGrant, 0, len(directives))
	for _, directive := range directives {
		if directive.name != "grant" || len(directive.args) < 4 || len(directive.children) != 0 {
			return nil, false
		}
		keyName := strings.TrimSpace(directive.args[0].value)
		if keyName == "" || !directive.args[0].quoted || !strings.EqualFold(directive.args[1].value, "name") {
			return nil, false
		}
		name := strings.TrimSpace(directive.args[2].value)
		if name == "@" {
			name = strings.TrimSuffix(zoneName, ".") + "."
		} else if !strings.HasSuffix(name, ".") {
			return nil, false
		}
		if _, valid := mdns.IsDomainName(name); !valid {
			return nil, false
		}
		canonicalName := strings.TrimSuffix(strings.ToLower(name), ".")
		canonicalZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneName)), ".")
		if canonicalName == "" || canonicalZone == "" ||
			(canonicalName != canonicalZone && !strings.HasSuffix(canonicalName, "."+canonicalZone)) {
			return nil, false
		}
		var types []string
		anyType := false
		seenTypes := make(map[string]bool)
		for _, token := range directive.args[3:] {
			typeName := strings.ToUpper(strings.TrimSpace(token.value))
			if typeName == "ANY" {
				anyType = true
				continue
			}
			if !validBINDUpdateType(typeName) || seenTypes[typeName] {
				return nil, false
			}
			seenTypes[typeName] = true
			types = append(types, typeName)
		}
		if anyType && len(types) > 0 {
			return nil, false
		}
		if anyType {
			types = nil
		}
		grants = append(grants, BINDConfigUpdateGrant{KeyName: keyName, Name: name, Types: types})
	}
	return grants, len(grants) > 0
}

func validBINDUpdateType(name string) bool {
	typeCode, ok := mdns.StringToType[name]
	if !ok {
		return false
	}
	switch typeCode {
	case mdns.TypeANY, mdns.TypeAXFR, mdns.TypeIXFR, mdns.TypeMAILA, mdns.TypeMAILB,
		mdns.TypeOPT, mdns.TypeTKEY, mdns.TypeTSIG:
		return false
	default:
		return true
	}
}

func bindNotifyKeyPolicySupported(keyNames []string, endpointCount int) bool {
	if len(keyNames) == 0 {
		return true
	}
	if len(keyNames) != endpointCount {
		return false
	}
	selected := ""
	keyless := false
	for _, name := range keyNames {
		canonical := canonicalBINDKeyName(name)
		if canonical == "" {
			keyless = true
			continue
		}
		if selected != "" && selected != canonical {
			return false
		}
		selected = canonical
	}
	return selected == "" || !keyless
}

func bindConfigTransferRules(directives []bindConfigDirective, aclDefinitions map[string][]bindConfigDirective, ambiguousACLs map[string]bool) ([]string, []string, bool) {
	if len(directives) == 1 && directives[0].name == "none" && len(directives[0].args) == 0 && len(directives[0].children) == 0 {
		return nil, nil, true
	}
	if len(directives) == 0 {
		return nil, nil, false
	}
	keys := make([]string, 0)
	networks := make([]string, 0)
	mapped := 0
	for _, directive := range directives {
		if directive.name == "key" {
			if len(directive.args) != 1 || !directive.args[0].quoted || len(directive.children) != 0 {
				return nil, nil, false
			}
			keys = append(keys, directive.args[0].value)
			mapped++
			continue
		}
		if len(directive.args) != 0 || len(directive.children) != 0 {
			return nil, nil, false
		}
		if network, ok := bindTransferNetwork(directive.name); ok {
			networks = append(networks, network)
			mapped++
			continue
		}
		if localNetworks, ok := bindTransferBuiltInACL(directive.name); ok {
			networks = append(networks, localNetworks...)
			mapped++
			continue
		}
		resolved, ok := resolveBINDTransferACL(directive.name, aclDefinitions, ambiguousACLs, make(map[string]bool), 0)
		if !ok {
			return nil, nil, false
		}
		networks = append(networks, resolved...)
		mapped++
	}
	return keys, networks, mapped == len(directives)
}

func resolveBINDTransferACL(name string, definitions map[string][]bindConfigDirective, ambiguous map[string]bool, visiting map[string]bool, depth int) ([]string, bool) {
	if depth >= maxBINDConfigDepth || ambiguous[name] || visiting[name] {
		return nil, false
	}
	entries, exists := definitions[name]
	if !exists || len(entries) == 0 {
		return nil, false
	}
	visiting[name] = true
	defer delete(visiting, name)
	networks := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if len(entry.args) != 0 || len(entry.children) != 0 {
			return nil, false
		}
		if network, ok := bindTransferNetwork(entry.name); ok {
			if _, exists := seen[network]; !exists {
				seen[network] = struct{}{}
				networks = append(networks, network)
			}
			continue
		}
		if localNetworks, ok := bindTransferBuiltInACL(entry.name); ok {
			for _, network := range localNetworks {
				if _, exists := seen[network]; !exists {
					seen[network] = struct{}{}
					networks = append(networks, network)
				}
			}
			continue
		}
		nested, ok := resolveBINDTransferACL(entry.name, definitions, ambiguous, visiting, depth+1)
		if !ok {
			return nil, false
		}
		for _, network := range nested {
			if _, exists := seen[network]; !exists {
				seen[network] = struct{}{}
				networks = append(networks, network)
			}
		}
	}
	return networks, len(networks) > 0
}

func bindTransferBuiltInACL(name string) ([]string, bool) {
	if name != "localhost" {
		return nil, false
	}
	return []string{"127.0.0.0/8", "::1/128"}, true
}

func bindACLContainsBroadGrant(directives []bindConfigDirective, definitions map[string][]bindConfigDirective, visiting map[string]bool, depth int) bool {
	if depth >= maxBINDConfigDepth {
		return false
	}
	for _, directive := range directives {
		if len(directive.args) != 0 || len(directive.children) != 0 || strings.HasPrefix(directive.name, "!") {
			continue
		}
		if strings.EqualFold(directive.name, "any") {
			return true
		}
		if prefix, err := netip.ParsePrefix(directive.name); err == nil {
			if prefix.Addr().Is4In6() && prefix.Bits() == 96 || prefix.Bits() == 0 {
				return true
			}
		}
		if visiting[directive.name] {
			continue
		}
		entries, exists := definitions[directive.name]
		if !exists {
			continue
		}
		visiting[directive.name] = true
		contains := bindACLContainsBroadGrant(entries, definitions, visiting, depth+1)
		delete(visiting, directive.name)
		if contains {
			return true
		}
	}
	return false
}

func permissiveBINDOption(option bindConfigDirective, aclDefinitions map[string][]bindConfigDirective) string {
	switch option.name {
	case "recursion":
		if len(option.args) == 1 && strings.EqualFold(option.args[0].value, "yes") {
			return "options.recursion"
		}
	case "allow-recursion", "allow-query-cache", "allow-transfer", "allow-update-forwarding":
		if bindACLContainsBroadGrant(option.children, aclDefinitions, make(map[string]bool), 0) {
			return "options." + option.name
		}
	}
	return ""
}

func bindTransferNetwork(value string) (string, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", false
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 {
			return "", false
		}
		return prefix.String(), true
	}
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()).String(), true
	}
	if address, network, err := net.ParseCIDR(value); err == nil {
		prefix, prefixErr := netip.ParsePrefix(network.String())
		parsedAddress, addressOK := netip.AddrFromSlice(address)
		if prefixErr != nil || !addressOK || prefix.Bits() == 0 {
			return "", false
		}
		return netip.PrefixFrom(parsedAddress.Unmap(), prefix.Bits()).Masked().String(), true
	}
	return "", false
}

func bindConfigKeyRules(directives []bindConfigDirective) ([]string, bool) {
	if len(directives) == 0 {
		return nil, false
	}
	if len(directives) == 1 && directives[0].name == "none" && len(directives[0].args) == 0 && len(directives[0].children) == 0 {
		return nil, true
	}
	keys := make([]string, 0, len(directives))
	for _, directive := range directives {
		if directive.name != "key" || len(directive.args) != 1 || !directive.args[0].quoted || len(directive.children) != 0 {
			return nil, false
		}
		keys = append(keys, directive.args[0].value)
	}
	return keys, len(keys) > 0
}

func analyzeBINDKey(directive bindConfigDirective) (BINDConfigKey, []BINDConfigFinding, string) {
	key := BINDConfigKey{SourceLine: directive.line}
	if len(directive.args) > 0 {
		key.Name = directive.args[0].value
	}
	var findings []BINDConfigFinding
	var secret string
	for _, child := range directive.children {
		values := bindConfigValues(child.args)
		switch child.name {
		case "algorithm":
			if len(values) > 0 {
				key.Algorithm = strings.TrimSuffix(strings.ToLower(values[0]), ".")
			}
		case "secret":
			if len(child.args) > 0 {
				secret = child.args[0].value
			}
			key.CredentialPresent = secret != ""
		default:
			findings = append(findings, unmappedBIND(child, "key setting is not mapped by the migration analyzer"))
		}
	}
	if !key.CredentialPresent {
		findings = append(findings, BINDConfigFinding{
			Directive: "key.secret", Line: directive.line,
			Reason: "key has no inline secret; configure its credential separately",
		})
	}
	return key, findings, secret
}

func analyzeBINDACL(directive bindConfigDirective) (BINDConfigACL, []BINDConfigFinding) {
	acl := BINDConfigACL{SourceLine: directive.line}
	if len(directive.args) > 0 {
		acl.Name = directive.args[0].value
	}
	for _, entry := range directive.children {
		values := bindConfigValues(entry.args)
		if len(values) == 0 {
			acl.Entries = append(acl.Entries, entry.name)
		} else {
			acl.Entries = append(acl.Entries, entry.name+" "+strings.Join(values, " "))
		}
	}
	return acl, nil
}

func bindMasterDetails(directives []bindConfigDirective) ([]string, []string) {
	var endpoints, keyNames []string
	for _, directive := range directives {
		values := make([]string, 0, len(directive.args))
		for _, token := range directive.args {
			values = append(values, token.value)
		}
		if strings.EqualFold(directive.name, "key") {
			continue
		}
		endpoint := directive.name
		keyName := ""
		for index := 0; index < len(values); index++ {
			switch strings.ToLower(values[index]) {
			case "port":
				if index+1 < len(values) {
					port := values[index+1]
					host := strings.Trim(endpoint, "[]")
					if net.ParseIP(host) != nil && strings.Contains(host, ":") {
						endpoint = net.JoinHostPort(host, port)
					} else {
						endpoint = host + ":" + port
					}
					index++
				}
			case "key":
				if index+1 < len(values) {
					keyName = values[index+1]
					index++
				}
			}
		}
		for _, child := range directive.children {
			if strings.EqualFold(child.name, "key") && len(child.args) > 0 {
				keyName = child.args[0].value
			}
		}
		endpoints = append(endpoints, endpoint)
		keyNames = append(keyNames, keyName)
	}
	return endpoints, keyNames
}

func bindConfigRules(directives []bindConfigDirective) []string {
	var rules []string
	for _, directive := range directives {
		values := bindConfigValues(directive.args)
		if len(values) > 0 {
			rules = append(rules, directive.name+" "+strings.Join(values, " "))
		} else if len(directive.children) == 0 {
			rules = append(rules, directive.name)
		}
		if len(directive.children) > 0 {
			rules = append(rules, bindConfigRules(directive.children)...)
		}
	}
	return rules
}

func bindConfigValues(tokens []bindConfigToken) []string {
	values := make([]string, 0, len(tokens))
	for _, token := range tokens {
		value := token.value
		if token.quoted {
			value = strconv.Quote(value)
		}
		values = append(values, value)
	}
	return values
}

func unmappedBIND(directive bindConfigDirective, reason string) BINDConfigFinding {
	return BINDConfigFinding{Directive: directive.name, Line: directive.line, Reason: reason}
}

func lexBINDConfig(source []byte) ([]bindConfigToken, error) {
	var tokens []bindConfigToken
	line := 1
	for index := 0; index < len(source); {
		if len(tokens) >= maxBINDConfigTokens {
			return nil, errInvalidBINDConfig
		}
		current := source[index]
		if current == '\n' {
			line++
			index++
			continue
		}
		if current == ' ' || current == '\t' || current == '\r' || current == '\f' {
			index++
			continue
		}
		if current == '#' || (current == '/' && index+1 < len(source) && source[index+1] == '/') {
			for index < len(source) && source[index] != '\n' {
				index++
			}
			continue
		}
		if current == '/' && index+1 < len(source) && source[index+1] == '*' {
			index += 2
			closed := false
			for index < len(source) {
				if source[index] == '\n' {
					line++
				}
				if source[index] == '*' && index+1 < len(source) && source[index+1] == '/' {
					index += 2
					closed = true
					break
				}
				index++
			}
			if !closed {
				return nil, fmt.Errorf("%w at line %d", errInvalidBINDConfig, line)
			}
			continue
		}
		if current == '{' || current == '}' || current == ';' {
			tokens = append(tokens, bindConfigToken{value: string(current), line: line})
			index++
			continue
		}
		if current == '"' {
			startLine := line
			index++
			var value strings.Builder
			closed := false
			for index < len(source) {
				character := source[index]
				if character == '\n' {
					line++
				}
				if character == '"' {
					index++
					closed = true
					break
				}
				if character == '\\' {
					if index+1 >= len(source) {
						break
					}
					if index+3 < len(source) && isOctal(source[index+1]) && isOctal(source[index+2]) && isOctal(source[index+3]) {
						value.WriteByte((source[index+1]-'0')*64 + (source[index+2]-'0')*8 + source[index+3] - '0')
						index += 4
						continue
					}
					value.WriteByte(source[index+1])
					index += 2
					continue
				}
				value.WriteByte(character)
				index++
			}
			if !closed {
				return nil, fmt.Errorf("%w at line %d", errInvalidBINDConfig, startLine)
			}
			tokens = append(tokens, bindConfigToken{value: value.String(), quoted: true, line: startLine})
			continue
		}
		start := index
		for index < len(source) {
			character := source[index]
			if character == ' ' || character == '\t' || character == '\r' || character == '\n' || character == '\f' || character == '{' || character == '}' || character == ';' || character == '"' {
				break
			}
			if character == '#' || (character == '/' && index+1 < len(source) && (source[index+1] == '/' || source[index+1] == '*')) {
				break
			}
			index++
		}
		if start == index {
			return nil, fmt.Errorf("%w at line %d", errInvalidBINDConfig, line)
		}
		tokens = append(tokens, bindConfigToken{value: string(source[start:index]), line: line})
	}
	return tokens, nil
}

func isOctal(value byte) bool {
	return value >= '0' && value <= '7'
}

func parseBINDConfig(tokens []bindConfigToken) ([]bindConfigDirective, error) {
	index := 0
	directives, err := parseBINDConfigBlock(tokens, &index, false, 0)
	if err != nil || index != len(tokens) {
		return nil, errInvalidBINDConfig
	}
	if len(directives) == 0 {
		return nil, errInvalidBINDConfig
	}
	return directives, nil
}

func parseBINDConfigBlock(tokens []bindConfigToken, index *int, nested bool, depth int) ([]bindConfigDirective, error) {
	if depth > maxBINDConfigDepth {
		return nil, errInvalidBINDConfig
	}
	var directives []bindConfigDirective
	for *index < len(tokens) {
		if tokens[*index].value == "}" {
			if !nested {
				return nil, errInvalidBINDConfig
			}
			*index++
			return directives, nil
		}
		line := tokens[*index].line
		var header []bindConfigToken
		for *index < len(tokens) && tokens[*index].value != "{" && tokens[*index].value != ";" && tokens[*index].value != "}" {
			header = append(header, tokens[*index])
			*index++
		}
		if len(header) == 0 || *index >= len(tokens) || tokens[*index].value == "}" {
			return nil, errInvalidBINDConfig
		}
		directive := bindConfigDirective{
			name: strings.ToLower(header[0].value), args: header[1:], line: line,
		}
		if tokens[*index].value == ";" {
			*index++
			directives = append(directives, directive)
			continue
		}
		*index++
		children, err := parseBINDConfigBlock(tokens, index, true, depth+1)
		if err != nil {
			return nil, errInvalidBINDConfig
		}
		if *index < len(tokens) && tokens[*index].value == ";" {
			*index++
		}
		directive.children = children
		directives = append(directives, directive)
	}
	if nested {
		return nil, errInvalidBINDConfig
	}
	return directives, nil
}
