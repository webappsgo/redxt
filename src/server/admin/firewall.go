package admin

import (
	"net/http"

	"github.com/webappsgo/redxt/src/config"
)

type firewallPageData struct {
	Read              config.RateBucket
	Write             config.RateBucket
	Health            config.RateBucket
	Auth              config.AuthRateLimit
	GlobalBurst       int
	BlocklistsEnabled bool
	BlocklistRules    int
	BlocklistSources  int
	GeoIPActive       bool
	GeoIPRules        int
	GeoIPDatabases    int
	AllowlistEntries  int
}

func (h *Handler) firewallPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	blocklists := h.blocklistPageData("")
	geoIPRules := len(h.config.Server.GeoIP.DenyCountries) + len(h.config.Server.GeoIP.AllowCountries)
	geoIPDatabases := 0
	if h.geoIPDatabases != nil {
		geoIPDatabases = len(h.geoIPDatabases())
	}
	data := firewallPageData{
		Read: h.config.Server.RateLimit.Read, Write: h.config.Server.RateLimit.Write,
		Health: h.config.Server.RateLimit.Health, Auth: h.config.Server.RateLimit.Auth,
		GlobalBurst:       h.config.Server.RateLimit.GlobalBurst,
		BlocklistsEnabled: h.config.Server.Security.Blocklists.Enabled,
		BlocklistRules:    blocklists.TotalRules, BlocklistSources: len(blocklists.Sources),
		GeoIPActive: geoIPRules > 0 && geoIPDatabases > 0,
		GeoIPRules:  geoIPRules, GeoIPDatabases: geoIPDatabases,
		AllowlistEntries: len(h.config.Server.Security.Allowlist),
	}
	page := h.page(w, r, h.translate(w, r, "admin_firewall.title"), data)
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.templates.Render(w, http.StatusOK, "adminfirewall", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
