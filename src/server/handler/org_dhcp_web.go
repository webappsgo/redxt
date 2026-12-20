package handler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

const orgDHCPWebPageSize = 100

type orgDHCPScopePageData struct {
	Slug              string
	Scope             store.OrgDHCPScope
	Scopes            []store.OrgDHCPScope
	Reservations      []store.OrgDHCPReservation
	Leases            []store.OrgDHCPLease
	Editable          bool
	Family            string
	Subnet            string
	PoolStart         string
	PoolEnd           string
	ServerAssignments string
	Relay             string
	Options           string
	DNSPolicy         string
}

type orgDHCPLeasePageData struct {
	Slug   string
	Leases []orgDHCPLeasePageRow
	Total  int
	State  string
	Scope  string
	Admin  bool
}

type orgDHCPLeasePageRow struct {
	Lease         store.OrgDHCPLease
	ExpiresAtView tokenPageTimeView
}

func (h *Handler) webOrgDHCPScopeList(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	scopes, _, err := h.svc.ListOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, orgDHCPWebPageSize, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "orgdhcpscopes", access.Org.Name+" DHCP", orgDHCPScopePageData{
		Slug: access.Org.Slug, Scopes: scopes, Editable: access.Role.Can(user.PermOrgSettings),
	})
}

func (h *Handler) webOrgDHCPScopeAddPage(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Role.Can(user.PermOrgSettings) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	h.render(w, r, http.StatusOK, "orgdhcpscopeform", "Add DHCP scope", orgDHCPScopePageData{
		Slug: access.Org.Slug, Family: "ipv4", Relay: "{}", Options: "{}", DNSPolicy: "{}",
	})
}

func (h *Handler) webOrgDHCPScopeAdd(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	input, err := orgDHCPScopeForm(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	item, err := h.svc.CreateOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, input)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if err := h.refreshOrgDHCPRelayPolicies(r.Context(), access.Org.ID, c.UserID, nil); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/dhcp/scopes/"+strconv.FormatInt(item.ID, 10))
}

func (h *Handler) webOrgDHCPScopePage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	scopeID, valid := pathID(r, "scope_id")
	if !valid {
		notFound(w)
		return
	}
	scope, err := h.svc.OrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	reservations, _, err := h.svc.ListOrgDHCPReservations(r.Context(), access.Org.ID, c.UserID, scope.ID, orgDHCPWebPageSize, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	leases, _, err := h.svc.ListOrgDHCPLeases(r.Context(), access.Org.ID, c.UserID, scope.ID, "", orgDHCPWebPageSize, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "orgdhcpscope", scope.Subnet, orgDHCPScopePageData{
		Slug: access.Org.Slug, Scope: scope, Reservations: reservations, Leases: leases,
		Editable: access.Role.Can(user.PermOrgSettings), Family: scope.Family, Subnet: scope.Subnet,
		PoolStart: scope.PoolStart, PoolEnd: scope.PoolEnd, ServerAssignments: string(scope.ServerAssignments), Relay: string(scope.Relay),
		Options: string(scope.ClientOptions), DNSPolicy: string(scope.DNSUpdatePolicy),
	})
}

func (h *Handler) webOrgDHCPScopeSave(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	scopeID, valid := pathID(r, "scope_id")
	if !valid {
		notFound(w)
		return
	}
	previous, err := h.svc.OrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	input, err := orgDHCPScopeForm(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	_, err = h.svc.UpdateOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID, service.OrgDHCPScopePatch{
		Family: &input.Family, Subnet: &input.Subnet, PoolStart: &input.PoolStart,
		PoolEnd: &input.PoolEnd, ServerAssignments: input.ServerAssignments, Relay: input.Relay, ClientOptions: input.ClientOptions,
		DNSUpdatePolicy: input.DNSUpdatePolicy,
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if err := h.refreshOrgDHCPRelayPolicies(r.Context(), access.Org.ID, c.UserID, &previous); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/dhcp/scopes/"+strconv.FormatInt(scopeID, 10))
}

func (h *Handler) webOrgDHCPLeasesPage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	if len(query["state"]) > 1 || len(query["scope_id"]) > 1 {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	state := strings.TrimSpace(query.Get("state"))
	var scopeID int64
	if raw := query.Get("scope_id"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 {
			h.orgError(w, r, access, service.ErrValidation)
			return
		}
		scopeID = parsed
	}
	leases, total, err := h.svc.ListOrgDHCPLeases(r.Context(), access.Org.ID, c.UserID, scopeID, state, orgDHCPWebPageSize, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang, displayZone := h.userAgentDisplaySettings(w, r, c.UserID)
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	leaseRows := make([]orgDHCPLeasePageRow, 0, len(leases))
	for _, lease := range leases {
		expiresAt := time.Time{}
		if lease.ExpiresAt != nil {
			expiresAt = *lease.ExpiresAt
		}
		leaseRows = append(leaseRows, orgDHCPLeasePageRow{
			Lease:         lease,
			ExpiresAtView: userDateTimeView(expiresAt, lang, displayZone, prefs.DateFormat, prefs.TimeFormat),
		})
	}
	h.render(w, r, http.StatusOK, "orgdhcplease", access.Org.Name+" DHCP leases", orgDHCPLeasePageData{
		Slug: access.Org.Slug, Leases: leaseRows, Total: total, State: state,
		Scope: query.Get("scope_id"), Admin: access.Role.Can(user.PermOrgSettings),
	})
}

func (h *Handler) webOrgDHCPLeaseRelease(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != "release" {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	leaseID, valid := pathID(r, "lease_id")
	if !valid {
		notFound(w)
		return
	}
	if _, err := h.svc.ReleaseOrgDHCPLease(r.Context(), access.Org.ID, c.UserID, leaseID); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/dhcp/leases")
}

func orgDHCPScopeForm(r *http.Request) (service.OrgDHCPScopeInput, error) {
	serverAssignments, err := dhcpArrayField(formValue(r, "server_assignments"))
	if err != nil {
		return service.OrgDHCPScopeInput{}, err
	}
	relay, err := dhcpObjectField(formValue(r, "relay"))
	if err != nil {
		return service.OrgDHCPScopeInput{}, err
	}
	options, err := dhcpObjectField(formValue(r, "client_options"))
	if err != nil {
		return service.OrgDHCPScopeInput{}, err
	}
	policy, err := dhcpObjectField(formValue(r, "dns_update_policy"))
	if err != nil {
		return service.OrgDHCPScopeInput{}, err
	}
	return service.OrgDHCPScopeInput{
		Family: formValue(r, "family"), Subnet: formValue(r, "subnet"),
		PoolStart: formValue(r, "pool_start"), PoolEnd: formValue(r, "pool_end"),
		ServerAssignments: serverAssignments, Relay: relay, ClientOptions: options, DNSUpdatePolicy: policy,
	}, nil
}

func dhcpArrayField(value string) (json.RawMessage, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return json.RawMessage(`[]`), nil
	}
	var array []json.RawMessage
	if err := json.Unmarshal([]byte(value), &array); err != nil || array == nil {
		return nil, service.ErrValidation
	}
	return json.RawMessage(value), nil
}

func dhcpObjectField(value string) (json.RawMessage, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return json.RawMessage(`{}`), nil
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(value), &object); err != nil || object == nil {
		return nil, service.ErrValidation
	}
	return json.RawMessage(value), nil
}
