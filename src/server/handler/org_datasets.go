package handler

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/redxt/src/service"
)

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
	items, err := h.svc.OrgDataZones(r.Context(), a.Org.ID, c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, items)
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
	limit := 100
	offset := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < 1 || n > 200 {
			badRequest(w)
			return
		}
		limit = n
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < 0 {
			badRequest(w)
			return
		}
		offset = n
	}
	items, err := h.svc.OrgDatasetRecords(r.Context(), a.Org.ID, c.UserID, id, limit, offset)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, items)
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
