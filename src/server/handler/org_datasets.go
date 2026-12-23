package handler

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

const maxOrgDatasetPage = 250

type orgDatasetCreateInput struct {
	Dataset        string         `json:"dataset"`
	Name           string         `json:"name"`
	Description    string         `json:"description"`
	Zone           string         `json:"zone"`
	SourceURL      string         `json:"source_url"`
	SourceSettings map[string]any `json:"source_settings"`
	Enabled        *bool          `json:"enabled"`
}
type orgDatasetPatchInput struct {
	Dataset        *string         `json:"dataset"`
	Name           *string         `json:"name"`
	Description    *string         `json:"description"`
	Zone           *string         `json:"zone"`
	SourceURL      *string         `json:"source_url"`
	SourceSettings *map[string]any `json:"source_settings"`
	Enabled        *bool           `json:"enabled"`
}
type orgDatasetRecordInput struct {
	Key      string         `json:"key"`
	Value    string         `json:"value"`
	Metadata map[string]any `json:"metadata"`
}
type orgDatasetRecordPatchInput struct {
	Key      *string         `json:"key"`
	Value    *string         `json:"value"`
	Metadata *map[string]any `json:"metadata"`
}

func (h *Handler) apiListOrgDataZones(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := orgDatasetPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	items, total, err := h.svc.OrgDataZones(r.Context(), a.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}
func (h *Handler) apiCreateOrgDataZone(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var in orgDatasetCreateInput
	if _, err := bind(r, &in); err != nil {
		badRequest(w)
		return
	}
	item, err := h.svc.CreateOrgDataZone(r.Context(), a.Org.ID, c.UserID, service.OrgDataZoneInput{Dataset: in.Dataset, Name: in.Name, Description: in.Description, Zone: in.Zone, SourceURL: in.SourceURL, SourceSettings: in.SourceSettings, Enabled: in.Enabled})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
func (h *Handler) apiReadOrgDataZone(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	item, err := h.svc.OrgDataZone(r.Context(), a.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
func (h *Handler) apiUpdateOrgDataZone(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	var in orgDatasetPatchInput
	if _, err := bind(r, &in); err != nil {
		return
	}
	if in.Dataset == nil && in.Name == nil && in.Description == nil && in.Zone == nil && in.SourceURL == nil && in.SourceSettings == nil && in.Enabled == nil {
		badRequest(w)
		return
	}
	item, err := h.svc.UpdateOrgDataZone(r.Context(), a.Org.ID, c.UserID, id, service.OrgDatasetPatch{Dataset: in.Dataset, Name: in.Name, Description: in.Description, Zone: in.Zone, SourceURL: in.SourceURL, SourceSettings: in.SourceSettings, Enabled: in.Enabled})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
func (h *Handler) apiDeleteOrgDataZone(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteOrgDataZone(r.Context(), a.Org.ID, c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}

func (h *Handler) apiListOrgDatasetRecords(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	page, limit, valid := orgDatasetPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	items, total, err := h.svc.OrgDatasetRecords(r.Context(), a.Org.ID, c.UserID, id, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func orgDatasetPage(r *http.Request) (int, int, bool) {
	page, limit := 1, maxOrgDatasetPage
	for key, target := range map[string]*int{"page": &page, "limit": &limit} {
		values, exists := r.URL.Query()[key]
		if !exists {
			continue
		}
		if len(values) != 1 {
			return 0, 0, false
		}
		value, err := strconv.Atoi(values[0])
		if err != nil || value < 1 {
			return 0, 0, false
		}
		*target = value
	}
	if limit > maxOrgDatasetPage {
		return 0, 0, false
	}
	return page, limit, true
}
func (h *Handler) apiCreateOrgDatasetRecord(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	var in orgDatasetRecordInput
	if _, err := bind(r, &in); err != nil {
		return
	}
	item, err := h.svc.CreateOrgDatasetRecord(r.Context(), a.Org.ID, c.UserID, id, service.OrgDatasetRecordInput{Key: in.Key, Value: in.Value, Metadata: in.Metadata})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
func (h *Handler) apiReadOrgDatasetRecord(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	did, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	id, ok := pathID(r, "record_id")
	if !ok {
		notFound(w)
		return
	}
	item, err := h.svc.OrgDatasetRecord(r.Context(), a.Org.ID, c.UserID, did, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
func (h *Handler) apiUpdateOrgDatasetRecord(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	did, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	id, ok := pathID(r, "record_id")
	if !ok {
		notFound(w)
		return
	}
	var in orgDatasetRecordPatchInput
	if _, err := bind(r, &in); err != nil {
		return
	}
	if in.Key == nil && in.Value == nil && in.Metadata == nil {
		badRequest(w)
		return
	}
	item, err := h.svc.UpdateOrgDatasetRecord(r.Context(), a.Org.ID, c.UserID, did, id, service.OrgDatasetRecordPatch{Key: in.Key, Value: in.Value, Metadata: in.Metadata})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, item)
}
func (h *Handler) apiDeleteOrgDatasetRecord(w http.ResponseWriter, r *http.Request) {
	c, a, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	did, ok := pathID(r, "dataset_id")
	if !ok {
		notFound(w)
		return
	}
	id, ok := pathID(r, "record_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteOrgDatasetRecord(r.Context(), a.Org.ID, c.UserID, did, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}
