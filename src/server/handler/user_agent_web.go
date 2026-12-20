package handler

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

type userAgentForm struct {
	Name               string
	Tags               string
	ZoneScope          string
	ZoneIDs            []int64
	PolicyIDs          []int64
	RegistrationWindow string
}

type userAgentZoneOption struct {
	Zone     model.Zone
	Selected bool
}

type userAgentPolicyOption struct {
	Policy   store.OrgDNSPolicy
	Selected bool
}

type userAgentPageData struct {
	Agents              []userAgentListItem
	Agent               admin.OrgAgent
	ServerPublic        []string
	PublicEgressDiffers bool
	HasAgent            bool
	Metrics             []userAgentMetricPageData
	ConnectedAt         tokenPageTimeView
	LastSeenAt          tokenPageTimeView
	Uptime              string
	Zones               []userAgentZoneOption
	Policies            []userAgentPolicyOption
	Form                userAgentForm
	Token               string
	Command             string
	PowerShellCommand   string
	Error               string
	Notice              string
}

type userAgentListItem struct {
	Agent    admin.OrgAgent
	LastSeen tokenPageTimeView
}

type userAgentMetricPageData struct {
	RecordedAt tokenPageTimeView
	CPU        string
	Memory     string
	Disk       string
	NetworkRX  string
	NetworkTX  string
	Load       string
}

func (h *Handler) webUserAgentsPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiUserAgents(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if h.admin == nil {
		h.renderErr(w, r, "message", "Personal agents", messageData{}, errors.New("user agent service is unavailable"))
		return
	}
	agents, err := h.admin.ListUserAgents(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Personal agents", messageData{}, err)
		return
	}
	lang, zone := h.userAgentDisplaySettings(w, r, c.UserID)
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Personal agents", messageData{}, err)
		return
	}
	agentViews := make([]userAgentListItem, 0, len(agents))
	for _, agent := range agents {
		agentViews = append(agentViews, userAgentListItem{Agent: agent, LastSeen: userDateTimeView(agent.LastSeenAt, lang, zone, prefs.DateFormat, prefs.TimeFormat)})
	}
	zones, policies, err := h.userAgentAssignmentOptions(r, c.UserID, nil)
	if err != nil {
		h.renderErr(w, r, "message", "Personal agents", messageData{}, err)
		return
	}
	data := userAgentPageData{
		Agents:   agentViews,
		Zones:    zones,
		Policies: policies,
		Form:     userAgentForm{ZoneScope: "all", RegistrationWindow: "24h"},
	}
	if r.URL.Query().Get("removed") == "1" {
		data.Notice = i18n.Translate(h.requestLanguage(w, r), "user_agents.removed")
	}
	h.render(w, r, http.StatusOK, "useragents", i18n.Translate(h.requestLanguage(w, r), "user_agents.title"), data)
}

func (h *Handler) webUserAgentPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiUserAgent(w, r)
		return
	}
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	data, err := h.userAgentPageData(w, r, c.UserID, r.PathValue("agent_id"))
	if errors.Is(err, admin.ErrAgentNotFound) {
		h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
			Body:     i18n.Translate(h.requestLanguage(w, r), "user_agents.not_found"),
			LinkURL:  "/users/agents",
			LinkText: i18n.Translate(h.requestLanguage(w, r), "user_agents.back"),
		})
		return
	}
	if err != nil {
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "user_agents.title"), messageData{}, err)
		return
	}
	data.Token = h.takeUserAgentTokenView(w, r, c.UserID)
	if data.Token != "" {
		if serverURL := orgAgentConnectionURL(h, r); serverURL != "" {
			data.Command = admin.AgentConnectionCommand(serverURL, data.Token)
			data.PowerShellCommand = admin.AgentPowerShellConnectionCommand(serverURL, data.Token)
		}
	}
	if r.URL.Query().Get("updated") == "1" {
		data.Notice = i18n.Translate(h.requestLanguage(w, r), "user_agents.updated")
	}
	h.render(w, r, http.StatusOK, "useragents", data.Agent.Name, data)
}

func (h *Handler) webCreateUserAgent(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if !h.userAgentAdminAvailable(w, r) {
		return
	}
	form, err := parseUserAgentForm(r)
	if err != nil {
		h.renderUserAgentFormError(w, r, c.UserID, "", form, err)
		return
	}
	created, err := h.admin.CreateUserAgent(r.Context(), c.UserID, admin.OrgAgentInput{
		Name: form.Name, Tags: splitAgentTags(form.Tags), ZoneScope: form.ZoneScope,
		ZoneIDs: form.ZoneIDs, PolicyIDs: form.PolicyIDs, RegistrationWindow: form.RegistrationWindow,
	})
	if err != nil {
		h.renderUserAgentFormError(w, r, c.UserID, "", form, err)
		return
	}
	h.setUserAgentTokenView(w, r, c.UserID, created.Agent.TokenID, created.Token)
	redirect(w, r, "/users/agents/"+created.Agent.ID)
}

func (h *Handler) webUpdateUserAgent(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if !h.userAgentAdminAvailable(w, r) {
		return
	}
	form, err := parseUserAgentForm(r)
	if err != nil {
		h.renderUserAgentFormError(w, r, c.UserID, r.PathValue("agent_id"), form, err)
		return
	}
	name := form.Name
	tags := splitAgentTags(form.Tags)
	scope := form.ZoneScope
	zones := form.ZoneIDs
	policies := form.PolicyIDs
	updated, err := h.admin.UpdateUserAgent(r.Context(), c.UserID, r.PathValue("agent_id"), admin.OrgAgentPatch{
		Name: &name, Tags: &tags, ZoneScope: &scope, ZoneIDs: &zones, PolicyIDs: &policies,
	})
	if err != nil {
		h.renderUserAgentFormError(w, r, c.UserID, r.PathValue("agent_id"), form, err)
		return
	}
	redirect(w, r, "/users/agents/"+updated.ID+"?updated=1")
}

func (h *Handler) webRotateUserAgentToken(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if !h.userAgentAdminAvailable(w, r) {
		return
	}
	token, err := h.admin.RegenerateUserAgentToken(r.Context(), c.UserID, r.PathValue("agent_id"))
	if errors.Is(err, admin.ErrAgentNotFound) {
		h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
			Body:     i18n.Translate(h.requestLanguage(w, r), "user_agents.not_found"),
			LinkURL:  "/users/agents",
			LinkText: i18n.Translate(h.requestLanguage(w, r), "user_agents.back"),
		})
		return
	}
	if err != nil {
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "user_agents.title"), messageData{}, err)
		return
	}
	h.setUserAgentTokenView(w, r, c.UserID, token.ID, token.Secret)
	redirect(w, r, "/users/agents/"+token.AgentID)
}

func (h *Handler) webDeleteUserAgent(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if !h.userAgentAdminAvailable(w, r) {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != "1" {
		h.renderUserAgentFormError(w, r, c.UserID, r.PathValue("agent_id"), userAgentForm{}, errors.New("agent removal confirmation is required"))
		return
	}
	if err := h.admin.RemoveUserAgent(r.Context(), c.UserID, r.PathValue("agent_id")); err != nil {
		if errors.Is(err, admin.ErrAgentNotFound) {
			h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
				Body:     i18n.Translate(h.requestLanguage(w, r), "user_agents.not_found"),
				LinkURL:  "/users/agents",
				LinkText: i18n.Translate(h.requestLanguage(w, r), "user_agents.back"),
			})
			return
		}
		h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "user_agents.title"), messageData{}, err)
		return
	}
	redirect(w, r, "/users/agents?removed=1")
}

func (h *Handler) renderUserAgentFormError(w http.ResponseWriter, r *http.Request, userID int64, agentID string, form userAgentForm, err error) {
	status := http.StatusBadRequest
	data := userAgentPageData{Form: form, Error: i18n.Translate(h.requestLanguage(w, r), "user_agents.invalid")}
	if agentID == "" {
		if h.admin != nil {
			agents, listErr := h.admin.ListUserAgents(r.Context(), userID)
			if listErr == nil {
				lang, zone := h.userAgentDisplaySettings(w, r, userID)
				prefs, prefsErr := h.svc.Preferences(r.Context(), userID)
				if prefsErr != nil {
					prefs.DateFormat, prefs.TimeFormat = "auto", "auto"
				}
				data.Agents = make([]userAgentListItem, 0, len(agents))
				for _, agent := range agents {
					data.Agents = append(data.Agents, userAgentListItem{Agent: agent, LastSeen: userDateTimeView(agent.LastSeenAt, lang, zone, prefs.DateFormat, prefs.TimeFormat)})
				}
			}
		}
	} else {
		pageData, loadErr := h.userAgentPageData(w, r, userID, agentID)
		if errors.Is(loadErr, admin.ErrAgentNotFound) {
			h.render(w, r, http.StatusNotFound, "message", "Not found", messageData{
				Body:     i18n.Translate(h.requestLanguage(w, r), "user_agents.not_found"),
				LinkURL:  "/users/agents",
				LinkText: i18n.Translate(h.requestLanguage(w, r), "user_agents.back"),
			})
			return
		}
		if loadErr == nil {
			data = pageData
			data.Error = i18n.Translate(h.requestLanguage(w, r), "user_agents.invalid")
			data.Form = form
		}
	}
	var currentAgent *admin.OrgAgent
	if data.HasAgent {
		currentAgent = &data.Agent
	} else {
		currentAgent = &admin.OrgAgent{ZoneIDs: data.Form.ZoneIDs, PolicyIDs: data.Form.PolicyIDs}
	}
	if zones, policies, optionErr := h.userAgentAssignmentOptions(r, userID, currentAgent); optionErr == nil {
		data.Zones, data.Policies = zones, policies
	}
	if err != nil && !errors.Is(err, admin.ErrAgentInvalid) && !strings.Contains(err.Error(), "confirmation") {
		data.Error = translate(err).Message
	}
	title := i18n.Translate(h.requestLanguage(w, r), "user_agents.title")
	if data.HasAgent {
		title = data.Agent.Name
	}
	h.render(w, r, status, "useragents", title, data)
}

func (h *Handler) userAgentAdminAvailable(w http.ResponseWriter, r *http.Request) bool {
	if h.admin != nil {
		return true
	}
	h.renderErr(w, r, "message", i18n.Translate(h.requestLanguage(w, r), "user_agents.title"), messageData{}, errors.New("user agent service is unavailable"))
	return false
}

func (h *Handler) userAgentPageData(w http.ResponseWriter, r *http.Request, userID int64, agentID string) (userAgentPageData, error) {
	if h.admin == nil {
		return userAgentPageData{}, errors.New("user agent service is unavailable")
	}
	agent, err := h.admin.UserAgentByID(r.Context(), userID, agentID)
	if err != nil {
		return userAgentPageData{}, err
	}
	metrics, err := h.admin.UserAgentMetrics(r.Context(), userID, agentID, 100)
	if err != nil {
		return userAgentPageData{}, err
	}
	lang, zone := h.userAgentDisplaySettings(w, r, userID)
	prefs, err := h.svc.Preferences(r.Context(), userID)
	if err != nil {
		return userAgentPageData{}, err
	}
	metricViews := make([]userAgentMetricPageData, 0, len(metrics))
	for _, metric := range metrics {
		metricViews = append(metricViews, userAgentMetricPageData{
			RecordedAt: userDateTimeView(metric.RecordedAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
			CPU:        localizedMetricFloat(metric.CPUPercent, "%", lang),
			Memory:     localizedMetricFloat(metric.MemoryPercent, "%", lang),
			Disk:       localizedMetricFloat(metric.DiskPercent, "%", lang),
			NetworkRX:  localizedMetricBytes(metric.NetworkRXBytes, lang),
			NetworkTX:  localizedMetricBytes(metric.NetworkTXBytes, lang),
			Load:       localizedMetricLoad(metric, lang),
		})
	}
	zones, policies, err := h.userAgentAssignmentOptions(r, userID, &agent)
	if err != nil {
		return userAgentPageData{}, err
	}
	var serverIPv4, serverIPv6 string
	if h.publicURLs != nil {
		serverIPv4, serverIPv6 = h.publicURLs.PublicIPs()
	}
	return userAgentPageData{Agent: agent, HasAgent: true, Metrics: metricViews,
		ServerPublic:        adminPublicAddressList(serverIPv4, serverIPv6),
		PublicEgressDiffers: admin.AgentPublicEgressDiffers(serverIPv4, serverIPv6, agent.PublicAddresses),
		ConnectedAt:         userDateTimeView(agent.ConnectedAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
		LastSeenAt:          userDateTimeView(agent.LastSeenAt, lang, zone, prefs.DateFormat, prefs.TimeFormat),
		Uptime:              commonformat.DurationSecondsInLanguage(agent.UptimeSeconds, lang),
		Zones:               zones, Policies: policies, Form: userAgentForm{
			Name: agent.Name, Tags: strings.Join(agent.Tags, ", "), ZoneScope: agent.ZoneScope,
			ZoneIDs: agent.ZoneIDs, PolicyIDs: agent.PolicyIDs,
		}}, nil
}

func adminPublicAddressList(ipv4, ipv6 string) []string {
	addresses := make([]string, 0, 2)
	if ipv4 != "" {
		addresses = append(addresses, ipv4)
	}
	if ipv6 != "" {
		addresses = append(addresses, ipv6)
	}
	return addresses
}

func (h *Handler) userAgentDisplaySettings(w http.ResponseWriter, r *http.Request, userID int64) (string, *time.Location) {
	lang := h.requestLanguage(w, r)
	if account, err := h.svc.User(r.Context(), userID); err == nil && strings.TrimSpace(account.Timezone) != "" && !strings.EqualFold(strings.TrimSpace(account.Timezone), "auto") && !strings.EqualFold(strings.TrimSpace(account.Timezone), "auto-detect") {
		if zone, err := time.LoadLocation(strings.TrimSpace(account.Timezone)); err == nil && !h.userAgentTorRequest(r) {
			return lang, zone
		}
	}
	return lang, h.serverDisplayZone(r)
}

func (h *Handler) serverDisplayZone(r *http.Request) *time.Location {
	if h.userAgentTorRequest(r) {
		return time.UTC
	}
	name := strings.TrimSpace(os.Getenv("TZ"))
	if name == "" {
		name = "America/New_York"
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		zone = time.UTC
	}
	return zone
}

func (h *Handler) userAgentTorRequest(r *http.Request) bool {
	if h.publicURLs != nil {
		_, fqdn, _ := h.publicURLs.URLVars(r)
		if strings.HasSuffix(strings.ToLower(fqdn), ".onion") {
			return true
		}
	}
	return strings.HasSuffix(strings.ToLower(r.Host), ".onion")
}

func localizedMetricFloat(value *float64, suffix, lang string) string {
	if value == nil {
		return "—"
	}
	return commonformat.NumberInLanguage(*value, lang) + suffix
}

func localizedMetricBytes(value *int64, lang string) string {
	if value == nil {
		return "—"
	}
	return commonformat.SizeInLanguage(*value, lang)
}

func localizedMetricLoad(metric admin.AgentMetricRecord, lang string) string {
	return localizedMetricFloat(metric.Load1, "", lang) + " / " + localizedMetricFloat(metric.Load5, "", lang) + " / " + localizedMetricFloat(metric.Load15, "", lang)
}

func (h *Handler) userAgentAssignmentOptions(r *http.Request, userID int64, agent *admin.OrgAgent) ([]userAgentZoneOption, []userAgentPolicyOption, error) {
	orgs, err := h.svc.OrgsForUser(r.Context(), userID)
	if err != nil {
		return nil, nil, err
	}
	var personalOrg *model.Org
	for i := range orgs {
		if orgs[i].Personal {
			personalOrg = &orgs[i]
			break
		}
	}
	if personalOrg == nil {
		return nil, nil, admin.ErrAgentNotFound
	}
	zones, err := h.svc.ListZones(r.Context(), personalOrg.ID, userID)
	if err != nil {
		return nil, nil, err
	}
	policies, err := h.svc.OrgDNSPolicies(r.Context(), personalOrg.ID, userID)
	if err != nil {
		return nil, nil, err
	}
	selectedZones := make(map[int64]bool)
	selectedPolicies := make(map[int64]bool)
	if agent != nil {
		for _, id := range agent.ZoneIDs {
			selectedZones[id] = true
		}
		for _, id := range agent.PolicyIDs {
			selectedPolicies[id] = true
		}
	}
	zoneOptions := make([]userAgentZoneOption, 0, len(zones))
	for _, zone := range zones {
		zoneOptions = append(zoneOptions, userAgentZoneOption{Zone: zone, Selected: selectedZones[zone.ID]})
	}
	policyOptions := make([]userAgentPolicyOption, 0, len(policies))
	for _, policy := range policies {
		policyOptions = append(policyOptions, userAgentPolicyOption{Policy: policy, Selected: selectedPolicies[policy.ID]})
	}
	return zoneOptions, policyOptions, nil
}

func parseUserAgentForm(r *http.Request) (userAgentForm, error) {
	if err := parseForm(r); err != nil {
		return userAgentForm{}, err
	}
	form := userAgentForm{
		Name:               strings.TrimSpace(formValue(r, "name")),
		Tags:               strings.TrimSpace(formValue(r, "tags")),
		ZoneScope:          strings.TrimSpace(formValue(r, "zone_scope")),
		RegistrationWindow: strings.TrimSpace(formValue(r, "registration_window")),
	}
	if form.ZoneScope == "" {
		form.ZoneScope = "all"
	}
	if form.RegistrationWindow == "" {
		form.RegistrationWindow = "24h"
	}
	var err error
	form.ZoneIDs, err = parseAgentIDs(r.Form["zone_ids"])
	if err != nil {
		return form, err
	}
	if form.ZoneScope == "all" {
		form.ZoneIDs = nil
	}
	form.PolicyIDs, err = parseAgentIDs(r.Form["policy_ids"])
	return form, err
}

func parseAgentIDs(values []string) ([]int64, error) {
	ids := make([]int64, 0, len(values))
	seen := make(map[int64]bool, len(values))
	for _, value := range values {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id < 1 || seen[id] {
			return nil, admin.ErrAgentInvalid
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

func splitAgentTags(raw string) []string {
	parts := strings.Split(raw, ",")
	tags := make([]string, 0, len(parts))
	for _, part := range parts {
		if tag := strings.TrimSpace(part); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}
