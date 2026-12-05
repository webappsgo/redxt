package handler

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

type zoneHistoryPageData struct {
	Slug       string
	Zone       model.Zone
	Versions   []model.ZoneVersion
	CanRestore bool
	Restored   bool
}

type zoneVersionPageData struct {
	Slug       string
	Zone       model.Zone
	Version    model.ZoneVersion
	CanRestore bool
}

func (h *Handler) webZoneHistoryPage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	zone, err := h.svc.Zone(r.Context(), access.Org.ID, c.UserID, zoneID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	versions, err := h.svc.ZoneHistory(r.Context(), access.Org.ID, c.UserID, zoneID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "zonehistory", i18n.Translate(h.requestLanguage(w, r), "public.pages.zone.history"), zoneHistoryPageData{
		Slug: access.Org.Slug, Zone: zone, Versions: versions,
		CanRestore: access.Can(user.PermZonesManage), Restored: r.URL.Query().Get("restored") == "1",
	})
}

func (h *Handler) webZoneVersionPage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	versionID, versionOK := pathID(r, "version_id")
	if !zoneOK || !versionOK {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	zone, err := h.svc.Zone(r.Context(), access.Org.ID, c.UserID, zoneID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	version, err := h.svc.ZoneVersion(r.Context(), access.Org.ID, c.UserID, zoneID, versionID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "zoneversion", i18n.Translate(h.requestLanguage(w, r), "public.pages.zone.version"), zoneVersionPageData{
		Slug: access.Org.Slug, Zone: zone, Version: version,
		CanRestore: access.Can(user.PermZonesManage),
	})
}

func (h *Handler) webRestoreZoneVersion(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != "restore" {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	versionID, versionOK := pathID(r, "version_id")
	if !zoneOK || !versionOK {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if _, err := h.svc.RestoreZoneVersion(r.Context(), access.Org.ID, c.UserID, zoneID, versionID); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	target := "/orgs/" + access.Org.Slug + "/zones/" + strconv.FormatInt(zoneID, 10) + "/history?restored=1"
	redirect(w, r, target)
}
