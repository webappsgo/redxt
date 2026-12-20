package handler

import "net/http"

func (h *Handler) apiListOrgZoneTransfers(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	result, err := h.svc.OrgZoneTransfers(r.Context(), access.Org.ID, c.UserID, zoneID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}

func (h *Handler) apiNotifyOrgZoneTransfers(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	result, err := h.svc.NotifyOrgZone(r.Context(), access.Org.ID, c.UserID, zoneID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}
