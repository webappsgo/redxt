package handler

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) apiListOrgDHCPScope(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, perPage, ok := domainListPage(r)
	if !ok || page > int(^uint(0)>>1)/perPage {
		badRequest(w)
		return
	}
	items, total, err := h.svc.ListOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, perPage, (page-1)*perPage)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, PerPage: perPage, Total: total, TotalPages: (total + perPage - 1) / perPage})
}

func (h *Handler) apiCreateOrgDHCPScope(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var input service.OrgDHCPScopeInput
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	item, err := h.svc.CreateOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	if err := h.refreshOrgDHCPRelayPolicies(r.Context(), access.Org.ID, c.UserID, nil); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiReadOrgDHCPScope(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	item, err := h.svc.OrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiUpdateOrgDHCPScope(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	previous, err := h.svc.OrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID)
	if err != nil {
		sendErr(w, err)
		return
	}
	var input service.OrgDHCPScopePatch
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	if input.Family == nil && input.Subnet == nil && input.PoolStart == nil && input.PoolEnd == nil && input.ServerAssignments == nil && input.Relay == nil && input.ClientOptions == nil && input.DNSUpdatePolicy == nil && input.BootProfileID == nil && input.Enabled == nil {
		badRequest(w)
		return
	}
	item, err := h.svc.UpdateOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	if err := h.refreshOrgDHCPRelayPolicies(r.Context(), access.Org.ID, c.UserID, &previous); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiDeleteOrgDHCPScope(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	previous, err := h.svc.OrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID)
	if err != nil {
		sendErr(w, err)
		return
	}
	if err := h.svc.DeleteOrgDHCPScope(r.Context(), access.Org.ID, c.UserID, scopeID); err != nil {
		sendErr(w, err)
		return
	}
	if err := h.refreshOrgDHCPRelayPolicies(r.Context(), access.Org.ID, c.UserID, &previous); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}

func (h *Handler) apiListOrgDHCPReservations(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	page, perPage, ok := domainListPage(r)
	if !ok || page > int(^uint(0)>>1)/perPage {
		badRequest(w)
		return
	}
	items, total, err := h.svc.ListOrgDHCPReservations(r.Context(), access.Org.ID, c.UserID, scopeID, perPage, (page-1)*perPage)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, PerPage: perPage, Total: total, TotalPages: (total + perPage - 1) / perPage})
}

func (h *Handler) apiCreateOrgDHCPReservation(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	var input service.OrgDHCPReservationInput
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	item, err := h.svc.CreateOrgDHCPReservation(r.Context(), access.Org.ID, c.UserID, scopeID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiUpdateOrgDHCPReservation(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	reservationID, ok := pathID(r, "reservation_id")
	if !ok {
		notFound(w)
		return
	}
	var input service.OrgDHCPReservationPatch
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	if input.ClientIdentifier == nil && input.Address == nil && input.Settings == nil && input.Enabled == nil {
		badRequest(w)
		return
	}
	item, err := h.svc.UpdateOrgDHCPReservation(r.Context(), access.Org.ID, c.UserID, scopeID, reservationID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiDeleteOrgDHCPReservation(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	scopeID, ok := pathID(r, "scope_id")
	if !ok {
		notFound(w)
		return
	}
	reservationID, ok := pathID(r, "reservation_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteOrgDHCPReservation(r.Context(), access.Org.ID, c.UserID, scopeID, reservationID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}

func (h *Handler) apiListOrgDHCPLeases(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	if len(query["scope_id"]) > 1 || len(query["state"]) > 1 {
		badRequest(w)
		return
	}
	page, perPage, ok := domainListPage(r)
	if !ok || page > int(^uint(0)>>1)/perPage {
		badRequest(w)
		return
	}
	var scopeID int64
	if raw := query.Get("scope_id"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 {
			badRequest(w)
			return
		}
		scopeID = parsed
	}
	items, total, err := h.svc.ListOrgDHCPLeases(r.Context(), access.Org.ID, c.UserID, scopeID, query.Get("state"), perPage, (page-1)*perPage)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, PerPage: perPage, Total: total, TotalPages: (total + perPage - 1) / perPage})
}

func (h *Handler) apiReleaseOrgDHCPLease(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	leaseID, ok := pathID(r, "lease_id")
	if !ok {
		notFound(w)
		return
	}
	item, err := h.svc.ReleaseOrgDHCPLease(r.Context(), access.Org.ID, c.UserID, leaseID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
