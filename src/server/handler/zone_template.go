package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
)

type zoneTemplateInput struct {
	Name        string                       `json:"name"`
	Description string                       `json:"description"`
	Variables   []model.ZoneTemplateVariable `json:"variables"`
	Records     []model.ZoneTemplateRecord   `json:"records"`
}

type zoneTemplatePatchInput struct {
	Name        *string                       `json:"name"`
	Description *string                       `json:"description"`
	Variables   *[]model.ZoneTemplateVariable `json:"variables"`
	Records     *[]model.ZoneTemplateRecord   `json:"records"`
}

func (h *Handler) apiListZoneTemplates(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	items, total, err := h.svc.ZoneTemplatesPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiCreateZoneTemplate(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body zoneTemplateInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	item, err := h.svc.CreateZoneTemplate(r.Context(), access.Org.ID, c.UserID, service.ZoneTemplateInput{
		Name: body.Name, Description: body.Description, Variables: body.Variables, Records: body.Records,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiReadZoneTemplate(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	templateID, ok := pathID(r, "template_id")
	if !ok {
		notFound(w)
		return
	}
	item, err := h.svc.ZoneTemplate(r.Context(), access.Org.ID, c.UserID, templateID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiUpdateZoneTemplate(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	templateID, ok := pathID(r, "template_id")
	if !ok {
		notFound(w)
		return
	}
	var body zoneTemplatePatchInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	if body.Name == nil && body.Description == nil && body.Variables == nil && body.Records == nil {
		badRequest(w)
		return
	}
	current, err := h.svc.ZoneTemplate(r.Context(), access.Org.ID, c.UserID, templateID)
	if err != nil {
		sendErr(w, err)
		return
	}
	if body.Name != nil {
		current.Name = *body.Name
	}
	if body.Description != nil {
		current.Description = *body.Description
	}
	if body.Variables != nil {
		current.Variables = *body.Variables
	}
	if body.Records != nil {
		current.Records = *body.Records
	}
	item, err := h.svc.UpdateZoneTemplate(r.Context(), access.Org.ID, c.UserID, templateID, service.ZoneTemplateInput{
		Name: current.Name, Description: current.Description, Variables: current.Variables, Records: current.Records,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}

func (h *Handler) apiDeleteZoneTemplate(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	templateID, ok := pathID(r, "template_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteZoneTemplate(r.Context(), access.Org.ID, c.UserID, templateID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}
