package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/service"
)

type ddnsHostPatchInput struct {
	Parked       *bool   `json:"parked"`
	ParkingPage  *string `json:"parking_page"`
	MXExchange   *string `json:"mx_exchange"`
	MXPreference *uint32 `json:"mx_preference"`
	CNAMEAlias   *string `json:"cname_alias"`
}

type ddnsHostCreateInput struct {
	Hostname     string `json:"hostname"`
	TTL          uint32 `json:"ttl"`
	MXExchange   string `json:"mx_exchange"`
	MXPreference uint32 `json:"mx_preference"`
	CNAMEAlias   string `json:"cname_alias"`
}

type ddnsUpdateInput struct {
	Hostname string  `json:"hostname"`
	IPv4     *string `json:"ipv4"`
	IPv6     *string `json:"ipv6"`
	TXT      *string `json:"txt"`
	Clear    bool    `json:"clear"`
}

func (h *Handler) apiDDNSUpdate(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	info, authenticated := middleware.AuthFromContext(r.Context())
	if !authenticated || !c.Token || !info.IsToken() || !strings.HasPrefix(info.TokenCapability, "ddns:update:") || !info.HasScope("records:write") {
		sendErr(w, service.ErrForbidden)
		return
	}
	hostID, err := strconv.ParseInt(strings.TrimPrefix(info.TokenCapability, "ddns:update:"), 10, 64)
	if err != nil || hostID < 1 {
		sendErr(w, service.ErrForbidden)
		return
	}
	var body ddnsUpdateInput
	if _, err = bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	result, err := h.svc.ApplyDDNSUpdate(r.Context(), c.UserID, hostID, service.DDNSUpdateInput{
		Hostname: body.Hostname, IPv4: body.IPv4, IPv6: body.IPv6, TXT: body.TXT,
		Clear: body.Clear, ClientIP: h.clientIP(r),
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}

func (h *Handler) apiCreateDDNSHost(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body ddnsHostCreateInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	created, err := h.svc.CreateDDNSHost(r.Context(), access.Org.ID, c.UserID,
		service.CreateDDNSHostInput{Hostname: body.Hostname, TTL: body.TTL, MXExchange: body.MXExchange, MXPreference: body.MXPreference, CNAMEAlias: body.CNAMEAlias})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, created)
}

func (h *Handler) apiListDDNSHosts(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	hosts, total, err := h.svc.DDNSHostsPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, hosts, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiReadDDNSHost(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	hostID, ok := pathID(r, "host_id")
	if !ok {
		notFound(w)
		return
	}
	host, err := h.svc.DDNSHost(r.Context(), access.Org.ID, c.UserID, hostID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, host)
}

func (h *Handler) apiUpdateDDNSHost(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	hostID, ok := pathID(r, "host_id")
	if !ok {
		notFound(w)
		return
	}
	var body ddnsHostPatchInput
	if _, err := bind(r, &body); err != nil || (body.Parked == nil && body.ParkingPage == nil && body.MXExchange == nil && body.MXPreference == nil && body.CNAMEAlias == nil) {
		badRequest(w)
		return
	}
	host, err := h.svc.UpdateDDNSHost(r.Context(), access.Org.ID, c.UserID, hostID,
		service.DDNSHostPatch{Parked: body.Parked, ParkingPage: body.ParkingPage, MXExchange: body.MXExchange, MXPreference: body.MXPreference, CNAMEAlias: body.CNAMEAlias})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, host)
}

func (h *Handler) apiDeleteDDNSHost(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	hostID, ok := pathID(r, "host_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteDDNSHost(r.Context(), access.Org.ID, c.UserID, hostID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}
