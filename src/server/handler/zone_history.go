package handler

import (
	"net/http"
)

func (h *Handler) apiListZoneHistory(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	versions, err := h.svc.ZoneHistory(r.Context(), access.Org.ID, c.UserID, zoneID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, versions)
}

func (h *Handler) apiReadZoneVersion(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	versionID, versionOK := pathID(r, "version_id")
	if !zoneOK || !versionOK {
		notFound(w)
		return
	}
	version, err := h.svc.ZoneVersion(r.Context(), access.Org.ID, c.UserID, zoneID, versionID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, version)
}

func (h *Handler) apiRestoreZoneVersion(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	versionID, versionOK := pathID(r, "version_id")
	if !zoneOK || !versionOK {
		notFound(w)
		return
	}
	zone, err := h.svc.RestoreZoneVersion(r.Context(), access.Org.ID, c.UserID, zoneID, versionID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, zone)
}
