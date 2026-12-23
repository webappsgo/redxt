package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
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
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	versions, total, err := h.svc.ZoneHistoryPage(r.Context(), access.Org.ID, c.UserID, zoneID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, versions, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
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
