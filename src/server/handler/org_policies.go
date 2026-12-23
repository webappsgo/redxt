package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) apiListOrgDNSPolicies(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	items, total, err := h.svc.OrgDNSPoliciesPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiCreateOrgDNSPolicy(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var input service.OrgDNSPolicyInput
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	item, err := h.svc.CreateOrgDNSPolicy(r.Context(), access.Org.ID, c.UserID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiReadOrgDNSPolicy(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "policy_id")
	if !ok {
		notFound(w)
		return
	}
	item, err := h.svc.OrgDNSPolicy(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiUpdateOrgDNSPolicy(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "policy_id")
	if !ok {
		notFound(w)
		return
	}
	var input service.OrgDNSPolicyPatch
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	if input.Name == nil && input.Description == nil && input.Rules == nil && input.Scope == nil {
		badRequest(w)
		return
	}
	item, err := h.svc.UpdateOrgDNSPolicy(r.Context(), access.Org.ID, c.UserID, id, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiDeleteOrgDNSPolicy(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "policy_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteOrgDNSPolicy(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}
