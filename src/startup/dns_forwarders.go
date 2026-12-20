package startup

import (
	"context"
	"fmt"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dns"
)

func configuredDNSForwarders(pair config.DNSForwarderPair) ([]dns.UpstreamForwarder, error) {
	choices := []config.DNSForwarder{pair.Primary, pair.Secondary}
	forwarders := make([]dns.UpstreamForwarder, 0, len(choices))
	for _, choice := range choices {
		endpoint, err := config.ResolveDNSForwarderEndpoint(choice)
		if err != nil {
			return nil, fmt.Errorf("resolve configured endpoint: %w", err)
		}
		forwarders = append(forwarders, dns.UpstreamForwarder{Endpoint: endpoint, Transport: choice.Transport})
	}
	return forwarders, nil
}

func configuredConditionalDNSForwarders(ctx context.Context, serverDB *database.DB) ([]dns.ConditionalForwardRule, error) {
	stored, err := database.ListDNSConditionalForwarders(ctx, serverDB)
	if err != nil {
		return nil, fmt.Errorf("load stored rules: %w", err)
	}
	rules := make([]dns.ConditionalForwardRule, 0, len(stored))
	for _, value := range stored {
		if !value.Enabled {
			continue
		}
		primary, err := configuredDNSForwarder(value.Primary)
		if err != nil {
			return nil, fmt.Errorf("resolve conditional rule %d primary: %w", value.ID, err)
		}
		secondary, err := configuredDNSForwarder(value.Secondary)
		if err != nil {
			return nil, fmt.Errorf("resolve conditional rule %d secondary: %w", value.ID, err)
		}
		rules = append(rules, dns.ConditionalForwardRule{
			ID: value.ID, MatchType: value.MatchType, MatchValue: value.MatchValue, Enabled: value.Enabled,
			Primary: primary, Secondary: secondary,
		})
	}
	return rules, nil
}

func configuredDNSClientGroupForwarders(ctx context.Context, serverDB *database.DB) ([]dns.ClientGroupForwardRule, error) {
	stored, err := database.ListDNSClientGroupForwarders(ctx, serverDB)
	if err != nil {
		return nil, fmt.Errorf("load client groups: %w", err)
	}
	rules := make([]dns.ClientGroupForwardRule, 0, len(stored))
	for _, value := range stored {
		if !value.Enabled {
			continue
		}
		primary, err := configuredDNSForwarder(value.Primary)
		if err != nil {
			return nil, fmt.Errorf("resolve client group %d primary: %w", value.ID, err)
		}
		secondary, err := configuredDNSForwarder(value.Secondary)
		if err != nil {
			return nil, fmt.Errorf("resolve client group %d secondary: %w", value.ID, err)
		}
		rules = append(rules, dns.ClientGroupForwardRule{ID: value.ID, Name: value.Name, MatchType: value.MatchType,
			MatchValue: value.MatchValue, Enabled: value.Enabled, Primary: primary, Secondary: secondary})
	}
	return rules, nil
}

func configuredDNSForwarder(value database.DNSForwarderChoice) (dns.UpstreamForwarder, error) {
	endpoint, err := config.ResolveDNSForwarderEndpoint(config.DNSForwarder{
		Profile: value.Profile, Transport: value.Transport, Endpoint: value.Endpoint,
	})
	if err != nil {
		return dns.UpstreamForwarder{}, err
	}
	return dns.UpstreamForwarder{Endpoint: endpoint, Transport: value.Transport}, nil
}

func configuredDNSNegativeTrustAnchors(values []config.DNSNegativeTrustAnchor) ([]dns.NegativeTrustAnchor, error) {
	anchors := make([]dns.NegativeTrustAnchor, 0, len(values))
	for _, value := range values {
		createdAt, err := time.Parse(time.RFC3339, value.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("parse DNS negative trust anchor creation time: %w", err)
		}
		expiresAt, err := time.Parse(time.RFC3339, value.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse DNS negative trust anchor expiry: %w", err)
		}
		anchors = append(anchors, dns.NegativeTrustAnchor{Zone: value.Zone, Reason: value.Reason,
			CreatedAt: createdAt, ExpiresAt: expiresAt})
	}
	return anchors, nil
}
