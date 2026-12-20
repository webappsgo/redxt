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

type dnsClientGroupInput struct {
	Name       string              `json:"name"`
	MatchType  string              `json:"match_type"`
	MatchValue string              `json:"match_value"`
	Enabled    *bool               `json:"enabled"`
	Primary    config.DNSForwarder `json:"primary"`
	Secondary  config.DNSForwarder `json:"secondary"`
}

type dnsClientGroupsInput struct {
	Groups []dnsClientGroupInput `json:"groups"`
}

type dnsClientGroupView struct {
	ID         int64                        `json:"id"`
	Name       string                       `json:"name"`
	MatchType  string                       `json:"match_type"`
	MatchValue string                       `json:"match_value"`
	Enabled    bool                         `json:"enabled"`
	Primary    conditionalForwardChoiceView `json:"primary"`
	Secondary  conditionalForwardChoiceView `json:"secondary"`
}

func (h *Handler) apiDNSClientGroups(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		groups, err := database.ListDNSClientGroupForwarders(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"groups": dnsClientGroupViews(groups)})
	case http.MethodPatch:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var input dnsClientGroupsInput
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
		if input.Groups == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		databaseGroups, resolverGroups, valid := validateDNSClientGroups(input.Groups)
		if !valid {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		credentials, err := database.ListDNSClientCredentials(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		enabledCredentials := make(map[string]bool, len(credentials))
		for _, credential := range credentials {
			enabledCredentials[credential.ID] = credential.Enabled
		}
		for _, group := range resolverGroups {
			if group.MatchType == "credential" && !enabledCredentials[group.MatchValue] {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				return
			}
		}
		if err := database.ReplaceDNSClientGroupForwarders(r.Context(), h.svc.serverDB, databaseGroups); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.dnsClientGroupForwardRulesChanged != nil {
			h.dnsClientGroupForwardRulesChanged(resolverGroups)
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "dns.client_groups_forwarders_updated", actor, map[string]any{"group_count": len(databaseGroups)}, true)
		stored, err := database.ListDNSClientGroupForwarders(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"groups": dnsClientGroupViews(stored)})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func dnsClientGroupViews(groups []database.DNSClientGroupForwarder) []dnsClientGroupView {
	views := make([]dnsClientGroupView, 0, len(groups))
	for _, group := range groups {
		views = append(views, dnsClientGroupView{ID: group.ID, Name: group.Name, MatchType: group.MatchType,
			MatchValue: group.MatchValue, Enabled: group.Enabled,
			Primary:   conditionalForwardChoiceView{Profile: group.Primary.Profile, Transport: group.Primary.Transport, Endpoint: group.Primary.Endpoint},
			Secondary: conditionalForwardChoiceView{Profile: group.Secondary.Profile, Transport: group.Secondary.Transport, Endpoint: group.Secondary.Endpoint}})
	}
	return views
}

func validateDNSClientGroups(input []dnsClientGroupInput) ([]database.DNSClientGroupForwarder, []dns.ClientGroupForwardRule, bool) {
	databaseGroups := make([]database.DNSClientGroupForwarder, 0, len(input))
	resolverGroups := make([]dns.ClientGroupForwardRule, 0, len(input))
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
		rule := dns.ClientGroupForwardRule{Name: value.Name, MatchType: value.MatchType, MatchValue: value.MatchValue, Enabled: enabled,
			Primary:   dns.UpstreamForwarder{Endpoint: primaryEndpoint, Transport: pair.Primary.Transport},
			Secondary: dns.UpstreamForwarder{Endpoint: secondaryEndpoint, Transport: pair.Secondary.Transport}}
		validated, err := dns.ValidateClientGroupForwardRules([]dns.ClientGroupForwardRule{rule})
		if err != nil {
			return nil, nil, false
		}
		rule = validated[0]
		databaseGroups = append(databaseGroups, database.DNSClientGroupForwarder{Name: rule.Name, MatchType: rule.MatchType, MatchValue: rule.MatchValue,
			Enabled: enabled, Primary: database.DNSForwarderChoice{Profile: pair.Primary.Profile, Transport: pair.Primary.Transport, Endpoint: pair.Primary.Endpoint},
			Secondary: database.DNSForwarderChoice{Profile: pair.Secondary.Profile, Transport: pair.Secondary.Transport, Endpoint: pair.Secondary.Endpoint}})
		resolverGroups = append(resolverGroups, rule)
	}
	validated, err := dns.ValidateClientGroupForwardRules(resolverGroups)
	if err != nil {
		return nil, nil, false
	}
	return databaseGroups, validated, true
}
