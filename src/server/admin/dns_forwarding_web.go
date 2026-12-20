package admin

import (
	"encoding/json"
	"net/http"

	"github.com/webappsgo/redxt/src/database"
)

type conditionalForwardRuleEditor struct {
	MatchType  string                       `json:"match_type"`
	MatchValue string                       `json:"match_value"`
	Enabled    bool                         `json:"enabled"`
	Primary    conditionalForwardChoiceView `json:"primary"`
	Secondary  conditionalForwardChoiceView `json:"secondary"`
}

type dnsClientGroupEditor struct {
	Name       string                       `json:"name"`
	MatchType  string                       `json:"match_type"`
	MatchValue string                       `json:"match_value"`
	Enabled    bool                         `json:"enabled"`
	Primary    conditionalForwardChoiceView `json:"primary"`
	Secondary  conditionalForwardChoiceView `json:"secondary"`
}

type dnsForwardingPageData struct {
	RulesJSON  string
	GroupsJSON string
	Error      string
}

func (h *Handler) dnsForwardingPageRoutes(base string) []adminPageRoute {
	return []adminPageRoute{
		{method: http.MethodGet, path: base + "/dns/forwarding", handler: h.dnsForwardingPage},
		{method: http.MethodPost, path: base + "/dns/forwarding", handler: h.saveDNSForwardingPage},
		{method: http.MethodGet, path: base + "/dns/client-credentials", handler: h.dnsClientCredentialsPage},
		{method: http.MethodPost, path: base + "/dns/client-credentials", handler: h.createDNSClientCredentialPage},
		{method: http.MethodPost, path: base + "/dns/client-credentials/{credential_id}/rotate", handler: h.rotateDNSClientCredentialPage},
		{method: http.MethodPost, path: base + "/dns/client-credentials/{credential_id}/delete", handler: h.deleteDNSClientCredentialPage},
	}
}

func (h *Handler) dnsForwardingPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	rules, err := database.ListDNSConditionalForwarders(r.Context(), h.svc.serverDB)
	if err != nil {
		h.renderDNSForwarding(w, r, http.StatusInternalServerError, dnsForwardingPageData{Error: h.translate(w, r, "admin_dns_forwarding.save_error")}, "")
		return
	}
	rulesJSON, err := conditionalForwardRuleEditorJSON(rules)
	if err != nil {
		h.renderDNSForwarding(w, r, http.StatusInternalServerError, dnsForwardingPageData{Error: h.translate(w, r, "admin_dns_forwarding.save_error")}, "")
		return
	}
	groups, err := database.ListDNSClientGroupForwarders(r.Context(), h.svc.serverDB)
	if err != nil {
		h.renderDNSForwarding(w, r, http.StatusInternalServerError, dnsForwardingPageData{Error: h.translate(w, r, "admin_dns_forwarding.save_error")}, "")
		return
	}
	groupsJSON, err := dnsClientGroupEditorJSON(groups)
	if err != nil {
		h.renderDNSForwarding(w, r, http.StatusInternalServerError, dnsForwardingPageData{Error: h.translate(w, r, "admin_dns_forwarding.save_error")}, "")
		return
	}
	notice := ""
	if r.URL.Query().Get("result") == "saved" {
		notice = h.translate(w, r, "admin_dns_forwarding.saved")
	}
	h.renderDNSForwarding(w, r, http.StatusOK, dnsForwardingPageData{RulesJSON: rulesJSON, GroupsJSON: groupsJSON}, notice)
}

func (h *Handler) saveDNSForwardingPage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderDNSForwarding(w, r, http.StatusBadRequest, dnsForwardingPageData{Error: h.translate(w, r, "admin_dns_forwarding.invalid")}, "")
		return
	}
	rulesJSON := formValue(r, "rules_json")
	var input []conditionalForwardRuleInput
	if json.Unmarshal([]byte(rulesJSON), &input) != nil {
		h.renderDNSForwarding(w, r, http.StatusUnprocessableEntity, dnsForwardingPageData{RulesJSON: rulesJSON, Error: h.translate(w, r, "admin_dns_forwarding.invalid")}, "")
		return
	}
	databaseRules, resolverRules, valid := validateConditionalForwardRules(input)
	if !valid {
		h.renderDNSForwarding(w, r, http.StatusUnprocessableEntity, dnsForwardingPageData{RulesJSON: rulesJSON, Error: h.translate(w, r, "admin_dns_forwarding.invalid")}, "")
		return
	}
	groupsJSON := formValue(r, "groups_json")
	var groupInput []dnsClientGroupInput
	if json.Unmarshal([]byte(groupsJSON), &groupInput) != nil || groupInput == nil {
		h.renderDNSForwarding(w, r, http.StatusUnprocessableEntity, dnsForwardingPageData{RulesJSON: rulesJSON, GroupsJSON: groupsJSON, Error: h.translate(w, r, "admin_dns_forwarding.invalid")}, "")
		return
	}
	databaseGroups, resolverGroups, groupsValid := validateDNSClientGroups(groupInput)
	if !groupsValid {
		h.renderDNSForwarding(w, r, http.StatusUnprocessableEntity, dnsForwardingPageData{RulesJSON: rulesJSON, GroupsJSON: groupsJSON, Error: h.translate(w, r, "admin_dns_forwarding.invalid")}, "")
		return
	}
	if err := database.ReplaceDNSForwardingConfiguration(r.Context(), h.svc.serverDB, databaseRules, databaseGroups); err != nil {
		h.renderDNSForwarding(w, r, http.StatusInternalServerError, dnsForwardingPageData{RulesJSON: rulesJSON, GroupsJSON: groupsJSON, Error: h.translate(w, r, "admin_dns_forwarding.save_error")}, "")
		return
	}
	if h.dnsConditionalForwardRulesChanged != nil {
		h.dnsConditionalForwardRulesChanged(resolverRules)
	}
	if h.dnsClientGroupForwardRulesChanged != nil {
		h.dnsClientGroupForwardRulesChanged(resolverGroups)
	}
	if h.audit != nil {
		h.audit("dns.conditional_forwarders_updated", account.Username, map[string]any{"rule_count": len(databaseRules), "client_group_count": len(databaseGroups)}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/dns/forwarding?result=saved")
}

func dnsClientGroupEditorJSON(groups []database.DNSClientGroupForwarder) (string, error) {
	editors := make([]dnsClientGroupEditor, 0, len(groups))
	for _, group := range groups {
		editors = append(editors, dnsClientGroupEditor{Name: group.Name, MatchType: group.MatchType, MatchValue: group.MatchValue, Enabled: group.Enabled,
			Primary:   conditionalForwardChoiceView{Profile: group.Primary.Profile, Transport: group.Primary.Transport, Endpoint: group.Primary.Endpoint},
			Secondary: conditionalForwardChoiceView{Profile: group.Secondary.Profile, Transport: group.Secondary.Transport, Endpoint: group.Secondary.Endpoint}})
	}
	encoded, err := json.MarshalIndent(editors, "", "  ")
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func (h *Handler) renderDNSForwarding(w http.ResponseWriter, r *http.Request, status int, data dnsForwardingPageData, notice string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_dns_forwarding.title"), data)
	page.Notice = notice
	if err := h.templates.Render(w, status, "admindnsforwarding", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func conditionalForwardRuleEditorJSON(rules []database.DNSConditionalForwarder) (string, error) {
	editors := make([]conditionalForwardRuleEditor, 0, len(rules))
	for _, rule := range rules {
		editors = append(editors, conditionalForwardRuleEditor{
			MatchType: rule.MatchType, MatchValue: rule.MatchValue, Enabled: rule.Enabled,
			Primary:   conditionalForwardChoiceView{Profile: rule.Primary.Profile, Transport: rule.Primary.Transport, Endpoint: rule.Primary.Endpoint},
			Secondary: conditionalForwardChoiceView{Profile: rule.Secondary.Profile, Transport: rule.Secondary.Transport, Endpoint: rule.Secondary.Endpoint},
		})
	}
	encoded, err := json.MarshalIndent(editors, "", "  ")
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
