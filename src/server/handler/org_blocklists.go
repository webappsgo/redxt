package handler

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

// apiOrgBlocklists lists or subscribes an organization to blocklist feeds.
func (h *Handler) apiOrgBlocklists(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		page, limit, valid := domainListPage(r)
		if !valid || page-1 > int(^uint(0)>>1)/limit {
			badRequest(w)
			return
		}
		items, total, err := h.svc.OrgBlocklistsPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
		if err != nil {
			sendErr(w, err)
			return
		}
		_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
	case http.MethodPost:
		var input service.OrgBlocklistInput
		if _, err := bind(r, &input); err != nil {
			badRequest(w)
			return
		}
		item, err := h.svc.CreateOrgBlocklist(r.Context(), access.Org.ID, c.UserID, input)
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, item)
	default:
		badRequest(w)
	}
}

// apiOrgBlocklist reads, updates, or unsubscribes from one org-owned feed.
func (h *Handler) apiOrgBlocklist(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	listID, err := strconv.ParseInt(r.PathValue("list_id"), 10, 64)
	if err != nil || listID < 1 {
		notFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, getErr := h.svc.OrgBlocklist(r.Context(), access.Org.ID, c.UserID, listID)
		if getErr != nil {
			sendErr(w, getErr)
			return
		}
		sendOK(w, item)
	case http.MethodPatch:
		var input service.OrgBlocklistInput
		if _, err := bind(r, &input); err != nil {
			badRequest(w)
			return
		}
		if input.URL == nil && input.Format == nil && input.PolicyScope == nil && input.Enabled == nil {
			badRequest(w)
			return
		}
		item, updateErr := h.svc.UpdateOrgBlocklist(r.Context(), access.Org.ID, c.UserID, listID, input)
		if updateErr != nil {
			sendErr(w, updateErr)
			return
		}
		sendOK(w, item)
	case http.MethodDelete:
		if err := h.svc.DeleteOrgBlocklist(r.Context(), access.Org.ID, c.UserID, listID); err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, map[string]bool{"deleted": true})
	default:
		badRequest(w)
	}
}
