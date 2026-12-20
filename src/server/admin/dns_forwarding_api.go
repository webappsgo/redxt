package admin

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/security"
)

type conditionalForwardRuleInput struct {
	MatchType  string              `json:"match_type"`
	MatchValue string              `json:"match_value"`
	Enabled    *bool               `json:"enabled"`
	Primary    config.DNSForwarder `json:"primary"`
	Secondary  config.DNSForwarder `json:"secondary"`
}

type conditionalForwardRulesInput struct {
	Rules []conditionalForwardRuleInput `json:"rules"`
}

type conditionalForwardRuleView struct {
	ID         int64                        `json:"id"`
	MatchType  string                       `json:"match_type"`
	MatchValue string                       `json:"match_value"`
	Enabled    bool                         `json:"enabled"`
	Primary    conditionalForwardChoiceView `json:"primary"`
	Secondary  conditionalForwardChoiceView `json:"secondary"`
}

type conditionalForwardChoiceView struct {
	Profile   string `json:"profile"`
	Transport string `json:"transport"`
	Endpoint  string `json:"endpoint,omitempty"`
}

func (h *Handler) apiDNSConditionalForwarders(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		rules, err := database.ListDNSConditionalForwarders(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"rules": conditionalForwardRuleViews(rules)})
	case http.MethodPatch:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var input conditionalForwardRulesInput
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			} else {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			}
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		databaseRules, resolverRules, valid := validateConditionalForwardRules(input.Rules)
		if !valid {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		if err := database.ReplaceDNSConditionalForwarders(r.Context(), h.svc.serverDB, databaseRules); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.dnsConditionalForwardRulesChanged != nil {
			h.dnsConditionalForwardRulesChanged(resolverRules)
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "dns.conditional_forwarders_updated", actor,
			map[string]any{"rule_count": len(databaseRules)}, true)
		w.Header().Set("Cache-Control", "no-store")
		stored, err := database.ListDNSConditionalForwarders(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, map[string]any{"rules": conditionalForwardRuleViews(stored)})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func conditionalForwardRuleViews(rules []database.DNSConditionalForwarder) []conditionalForwardRuleView {
	views := make([]conditionalForwardRuleView, 0, len(rules))
	for _, rule := range rules {
		views = append(views, conditionalForwardRuleView{
			ID: rule.ID, MatchType: rule.MatchType, MatchValue: rule.MatchValue, Enabled: rule.Enabled,
			Primary:   conditionalForwardChoiceView{Profile: rule.Primary.Profile, Transport: rule.Primary.Transport, Endpoint: rule.Primary.Endpoint},
			Secondary: conditionalForwardChoiceView{Profile: rule.Secondary.Profile, Transport: rule.Secondary.Transport, Endpoint: rule.Secondary.Endpoint},
		})
	}
	return views
}

func validateConditionalForwardRules(input []conditionalForwardRuleInput) ([]database.DNSConditionalForwarder, []dns.ConditionalForwardRule, bool) {
	databaseRules := make([]database.DNSConditionalForwarder, 0, len(input))
	resolverRules := make([]dns.ConditionalForwardRule, 0, len(input))
	for _, value := range input {
		pair, err := config.ValidateDNSForwarderPair(config.DNSForwarderPair{Primary: value.Primary, Secondary: value.Secondary}, config.DefaultConfig().DNS.Forwarders)
		if err != nil {
			return nil, nil, false
		}
		primaryEndpoint, err := config.ResolveDNSForwarderEndpoint(pair.Primary)
		if err != nil {
			return nil, nil, false
		}
		secondaryEndpoint, err := config.ResolveDNSForwarderEndpoint(pair.Secondary)
		if err != nil {
			return nil, nil, false
		}
		enabled := true
		if value.Enabled != nil {
			enabled = *value.Enabled
		}
		rule := dns.ConditionalForwardRule{
			MatchType: value.MatchType, MatchValue: value.MatchValue, Enabled: enabled,
			Primary:   dns.UpstreamForwarder{Endpoint: primaryEndpoint, Transport: pair.Primary.Transport},
			Secondary: dns.UpstreamForwarder{Endpoint: secondaryEndpoint, Transport: pair.Secondary.Transport},
		}
		validated, err := dns.ValidateConditionalForwardRules([]dns.ConditionalForwardRule{rule})
		if err != nil {
			return nil, nil, false
		}
		rule = validated[0]
		databaseRules = append(databaseRules, database.DNSConditionalForwarder{
			MatchType: rule.MatchType, MatchValue: rule.MatchValue, Enabled: enabled,
			Primary:   database.DNSForwarderChoice{Profile: pair.Primary.Profile, Transport: pair.Primary.Transport, Endpoint: pair.Primary.Endpoint},
			Secondary: database.DNSForwarderChoice{Profile: pair.Secondary.Profile, Transport: pair.Secondary.Transport, Endpoint: pair.Secondary.Endpoint},
		})
		resolverRules = append(resolverRules, rule)
	}
	validated, err := dns.ValidateConditionalForwardRules(resolverRules)
	if err != nil {
		return nil, nil, false
	}
	return databaseRules, validated, true
}
