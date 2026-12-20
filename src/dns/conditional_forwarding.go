package dns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/config"
)

type recursiveClientAddressContextKey struct{}
type recursiveClientCredentialContextKey struct{}

func withRecursiveClientAddress(ctx context.Context, address netip.Addr) context.Context {
	return context.WithValue(ctx, recursiveClientAddressContextKey{}, address.Unmap())
}

func recursiveClientAddress(ctx context.Context) netip.Addr {
	if ctx == nil {
		return netip.Addr{}
	}
	address, _ := ctx.Value(recursiveClientAddressContextKey{}).(netip.Addr)
	return address
}

func withRecursiveClientCredential(ctx context.Context, credentialID string) context.Context {
	return context.WithValue(ctx, recursiveClientCredentialContextKey{}, credentialID)
}

func recursiveClientCredential(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	credentialID, _ := ctx.Value(recursiveClientCredentialContextKey{}).(string)
	return credentialID
}

var ErrInvalidConditionalForwardRule = errors.New("dns: invalid conditional forward rule")

const maxConditionalForwardPatternLength = 512

// ConditionalForwardRule routes matching questions through its own upstream
// pair. Rules are ordered from most specific to least specific by validation.
type ConditionalForwardRule struct {
	ID         int64
	MatchType  string
	MatchValue string
	Enabled    bool
	Primary    UpstreamForwarder
	Secondary  UpstreamForwarder
	compiled   *regexp.Regexp
	prefix     netip.Prefix
}

// ClientGroupForwardRule selects an upstream pair for a credential, client IP, or subnet.
type ClientGroupForwardRule struct {
	ID         int64
	Name       string
	MatchType  string
	MatchValue string
	Enabled    bool
	Primary    UpstreamForwarder
	Secondary  UpstreamForwarder
	prefix     netip.Prefix
	address    netip.Addr
}

func conditionalForwarderHealthKey(rule ConditionalForwardRule) string {
	if rule.ID > 0 {
		return "conditional:" + strconv.FormatInt(rule.ID, 10) + ":" + forwarderPairHealthSuffix(rule.Primary, rule.Secondary)
	}
	return "conditional:" + rule.MatchType + ":" + strings.ToLower(rule.MatchValue) + ":" + forwarderPairHealthSuffix(rule.Primary, rule.Secondary)
}

func clientGroupForwarderHealthKey(rule ClientGroupForwardRule) string {
	if rule.ID > 0 {
		return "client-group:" + strconv.FormatInt(rule.ID, 10) + ":" + forwarderPairHealthSuffix(rule.Primary, rule.Secondary)
	}
	return "client-group:" + strings.ToLower(rule.Name) + ":" + forwarderPairHealthSuffix(rule.Primary, rule.Secondary)
}

func forwarderPairHealthSuffix(primary, secondary UpstreamForwarder) string {
	value := primary.Transport + "\x00" + primary.Endpoint + "\x00" + secondary.Transport + "\x00" + secondary.Endpoint
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

var ErrInvalidClientGroupForwardRule = errors.New("dns: invalid client-group forward rule")

// ValidateClientGroupForwardRules canonicalizes network identities and
// requires a distinct, valid upstream pair for every enabled group.
func ValidateClientGroupForwardRules(rules []ClientGroupForwardRule) ([]ClientGroupForwardRule, error) {
	validated := make([]ClientGroupForwardRule, 0, len(rules))
	seenNames := make(map[string]struct{}, len(rules))
	seenMatches := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		rule.Name = strings.TrimSpace(rule.Name)
		rule.MatchType = strings.ToLower(strings.TrimSpace(rule.MatchType))
		rule.MatchValue = strings.TrimSpace(rule.MatchValue)
		if rule.Name == "" || len(rule.Name) > 100 || rule.MatchValue == "" || len(rule.MatchValue) > 128 ||
			validateConditionalForwardPair(ConditionalForwardRule{Primary: rule.Primary, Secondary: rule.Secondary}) != nil {
			return nil, ErrInvalidClientGroupForwardRule
		}
		switch rule.MatchType {
		case "ip":
			address, err := netip.ParseAddr(rule.MatchValue)
			if err != nil || address.Is4In6() || !address.IsValid() {
				return nil, ErrInvalidClientGroupForwardRule
			}
			rule.address = address.Unmap()
			rule.MatchValue = rule.address.String()
		case "subnet":
			prefix, err := netip.ParsePrefix(rule.MatchValue)
			if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				return nil, ErrInvalidClientGroupForwardRule
			}
			rule.prefix = prefix
			rule.MatchValue = prefix.String()
		case "credential":
			if strings.ContainsAny(rule.MatchValue, " \t\r\n") {
				return nil, ErrInvalidClientGroupForwardRule
			}
		default:
			return nil, ErrInvalidClientGroupForwardRule
		}
		nameKey := strings.ToLower(rule.Name)
		matchKey := rule.MatchType + "\x00" + rule.MatchValue
		if _, exists := seenNames[nameKey]; exists {
			return nil, ErrInvalidClientGroupForwardRule
		}
		if _, exists := seenMatches[matchKey]; exists {
			return nil, ErrInvalidClientGroupForwardRule
		}
		seenNames[nameKey] = struct{}{}
		seenMatches[matchKey] = struct{}{}
		validated = append(validated, rule)
	}
	sort.SliceStable(validated, func(i, j int) bool {
		left, right := validated[i], validated[j]
		if left.MatchType == "credential" || right.MatchType == "credential" {
			return left.MatchType == "credential" && right.MatchType != "credential"
		}
		if left.MatchType == "ip" || right.MatchType == "ip" {
			return left.MatchType == "ip" && right.MatchType != "ip"
		}
		return left.prefix.Bits() > right.prefix.Bits()
	})
	return validated, nil
}

// SelectClientGroupForwardRuleForIdentity prioritizes credentials over IP rules.
func SelectClientGroupForwardRuleForIdentity(rules []ClientGroupForwardRule, credentialID string, client netip.Addr) (ClientGroupForwardRule, bool) {
	if credentialID != "" {
		for _, rule := range rules {
			if rule.Enabled && rule.MatchType == "credential" && rule.MatchValue == credentialID {
				return rule, true
			}
		}
	}
	return SelectClientGroupForwardRule(rules, client)
}

// SelectClientGroupForwardRule uses exact addresses before the most specific
// subnet, preserving input order for equal-prefix subnets.
func SelectClientGroupForwardRule(rules []ClientGroupForwardRule, client netip.Addr) (ClientGroupForwardRule, bool) {
	if !client.IsValid() {
		return ClientGroupForwardRule{}, false
	}
	client = client.Unmap()
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if rule.MatchType == "ip" && rule.address == client || rule.MatchType == "subnet" && rule.prefix.Contains(client) {
			return rule, true
		}
	}
	return ClientGroupForwardRule{}, false
}

// ValidateConditionalForwardRules canonicalizes rule values and rejects
// ambiguous duplicate match keys before the rules reach the resolver.
func ValidateConditionalForwardRules(rules []ConditionalForwardRule) ([]ConditionalForwardRule, error) {
	validated := make([]ConditionalForwardRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		rule.MatchType = strings.ToLower(strings.TrimSpace(rule.MatchType))
		rule.MatchValue = strings.TrimSpace(rule.MatchValue)
		if rule.MatchValue == "" || len(rule.MatchValue) > maxConditionalForwardPatternLength {
			return nil, ErrInvalidConditionalForwardRule
		}
		if err := validateConditionalForwardPair(rule); err != nil {
			return nil, err
		}
		switch rule.MatchType {
		case "subnet":
			prefix, err := netip.ParsePrefix(rule.MatchValue)
			if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				return nil, ErrInvalidConditionalForwardRule
			}
			rule.prefix = prefix
			rule.MatchValue = prefix.String()
		case "domain":
			name, err := canonicalConditionalDomain(rule.MatchValue)
			if err != nil {
				return nil, err
			}
			rule.MatchValue = name
		case "tld":
			name, err := canonicalConditionalDomain(strings.TrimPrefix(rule.MatchValue, "."))
			if err != nil || strings.Contains(strings.TrimSuffix(name, "."), ".") {
				return nil, ErrInvalidConditionalForwardRule
			}
			rule.MatchValue = name
		case "regex":
			compiled, err := regexp.Compile(rule.MatchValue)
			if err != nil {
				return nil, ErrInvalidConditionalForwardRule
			}
			rule.compiled = compiled
		default:
			return nil, ErrInvalidConditionalForwardRule
		}
		key := rule.MatchType + "\x00" + strings.ToLower(rule.MatchValue)
		if _, exists := seen[key]; exists {
			return nil, ErrInvalidConditionalForwardRule
		}
		seen[key] = struct{}{}
		validated = append(validated, rule)
	}
	sort.SliceStable(validated, func(i, j int) bool {
		left, right := validated[i], validated[j]
		if left.MatchType == "subnet" && right.MatchType == "subnet" {
			return left.prefix.Bits() > right.prefix.Bits()
		}
		if left.MatchType == "domain" && right.MatchType == "domain" {
			return len(left.MatchValue) > len(right.MatchValue)
		}
		return conditionalMatchRank(left.MatchType) < conditionalMatchRank(right.MatchType)
	})
	return validated, nil
}

func canonicalConditionalDomain(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	_, valid := mdns.IsDomainName(value + ".")
	if value == "" || !valid {
		return "", ErrInvalidConditionalForwardRule
	}
	return value + ".", nil
}

func conditionalMatchRank(matchType string) int {
	switch matchType {
	case "subnet":
		return 0
	case "domain":
		return 1
	case "tld":
		return 2
	default:
		return 3
	}
}

// Matches reports whether a rule applies to the client and question. A domain
// match includes the named domain and all of its subdomains.
func (rule ConditionalForwardRule) Matches(client netip.Addr, question string) bool {
	if !rule.Enabled {
		return false
	}
	name, err := canonicalConditionalDomain(question)
	if err != nil {
		return false
	}
	switch rule.MatchType {
	case "subnet":
		prefix := rule.prefix
		if !prefix.IsValid() {
			var err error
			prefix, err = netip.ParsePrefix(rule.MatchValue)
			if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				return false
			}
		}
		return client.IsValid() && prefix.Contains(client.Unmap())
	case "domain":
		name = strings.TrimSuffix(name, ".")
		target := strings.TrimSuffix(strings.ToLower(rule.MatchValue), ".")
		return name == target || strings.HasSuffix(name, "."+target)
	case "tld":
		name = strings.TrimSuffix(name, ".")
		target := strings.TrimSuffix(strings.ToLower(rule.MatchValue), ".")
		return name == target || strings.HasSuffix(name, "."+target)
	case "regex":
		compiled := rule.compiled
		if compiled == nil {
			compiled = regexp.MustCompile(rule.MatchValue)
		}
		return compiled.MatchString(name)
	default:
		return false
	}
}

// SelectConditionalForwardRule returns the first matching rule from the
// validated, specificity-ordered rule set.
func SelectConditionalForwardRule(rules []ConditionalForwardRule, client netip.Addr, question string) (ConditionalForwardRule, bool) {
	for _, rule := range rules {
		if rule.Matches(client, question) {
			return rule, true
		}
	}
	return ConditionalForwardRule{}, false
}

func validateConditionalForwardPair(rule ConditionalForwardRule) error {
	if err := validateConditionalForwarder(rule.Primary); err != nil {
		return fmt.Errorf("%w: primary upstream is invalid", ErrInvalidConditionalForwardRule)
	}
	if err := validateConditionalForwarder(rule.Secondary); err != nil {
		return fmt.Errorf("%w: secondary upstream is invalid", ErrInvalidConditionalForwardRule)
	}
	if strings.EqualFold(strings.TrimSpace(rule.Primary.Transport), strings.TrimSpace(rule.Secondary.Transport)) &&
		strings.EqualFold(strings.TrimSpace(rule.Primary.Endpoint), strings.TrimSpace(rule.Secondary.Endpoint)) {
		return ErrInvalidConditionalForwardRule
	}
	return nil
}

func validateConditionalForwarder(forwarder UpstreamForwarder) error {
	if strings.TrimSpace(forwarder.Endpoint) == "" || strings.TrimSpace(forwarder.Transport) == "" {
		return ErrInvalidConditionalForwardRule
	}
	_, err := config.ResolveDNSForwarderEndpoint(config.DNSForwarder{
		Profile: "custom", Transport: forwarder.Transport, Endpoint: forwarder.Endpoint,
	})
	if err != nil {
		return ErrInvalidConditionalForwardRule
	}
	return nil
}
