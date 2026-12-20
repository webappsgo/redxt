package admin

import (
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

type allowlistPageEntry struct {
	ID             string
	CIDR           string
	Description    string
	AddedBy        string
	AddedAtDisplay string
	AddedAtRFC3339 string
}

type allowlistPageData struct {
	Entries []allowlistPageEntry
	CheckIP string
	Match   *config.AllowlistEntry
	Error   string
	Saved   bool
	Removed bool
	Added   bool
}

func (h *Handler) allowlistPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	data := allowlistPageData{
		CheckIP: r.URL.Query().Get("ip"),
		Saved:   r.URL.Query().Get("saved") == "1",
		Added:   r.URL.Query().Get("added") == "1",
		Removed: r.URL.Query().Get("removed") == "1",
	}
	entries, err := h.listAllowlistEntries(r)
	if err != nil {
		slogAllowlistError("render page", err)
		data.Error = h.translate(w, r, "admin.allowlist.load_error")
	} else {
		for _, entry := range entries {
			formatted := formatAdminAgentTime(entry.AddedAt, lang, zone, dateFormat, timeFormat)
			data.Entries = append(data.Entries, allowlistPageEntry{
				ID:   base64.RawURLEncoding.EncodeToString([]byte(entry.CIDR)),
				CIDR: entry.CIDR, Description: entry.Description, AddedBy: entry.AddedBy,
				AddedAtDisplay: formatted.Display, AddedAtRFC3339: formatted.RFC3339,
			})
		}
	}
	if data.CheckIP != "" {
		addr, parseErr := netip.ParseAddr(data.CheckIP)
		if parseErr != nil || addr.Zone() != "" {
			data.Error = h.translate(w, r, "admin.allowlist.invalid_ip")
		} else if h.allowlistLookup != nil {
			data.CheckIP = addr.String()
			data.Match = h.allowlistLookup.Match(data.CheckIP)
		}
	}
	page := h.page(w, r, h.translate(w, r, "admin.allowlist.title"), data)
	if data.Saved || data.Added || data.Removed {
		page.Notice = h.translate(w, r, "admin.allowlist.saved")
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.templates.Render(w, http.StatusOK, "adminallowlist", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) addAllowlistPageEntry(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if parseForm(r) != nil || h.securityDB == nil || h.allowlistLookup == nil {
		h.renderAllowlistPageError(w, r, http.StatusBadRequest, "admin.allowlist.save_error")
		return
	}
	cidr, err := config.NormalizeAllowlistCIDR(r.PostFormValue("cidr"))
	if err != nil || allowlistCIDRTooBroad(cidr) {
		h.renderAllowlistPageError(w, r, http.StatusUnprocessableEntity, "admin.allowlist.invalid_cidr")
		return
	}
	description := strings.TrimSpace(r.PostFormValue("description"))
	if description == "" {
		description = "(no description)"
	}
	h.allowlistMu.Lock()
	defer h.allowlistMu.Unlock()
	entries, err := h.listAllowlistEntries(r)
	if err != nil {
		h.renderAllowlistPageError(w, r, http.StatusInternalServerError, "admin.allowlist.save_error")
		return
	}
	for _, entry := range entries {
		if entry.CIDR == cidr {
			h.renderAllowlistPageError(w, r, http.StatusConflict, "admin.allowlist.duplicate")
			return
		}
	}
	now := time.Now().UTC()
	if _, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
		`INSERT INTO allowlist_entries (cidr, description, added_by, added_at) VALUES (?, ?, ?, ?)`,
		cidr, description, admin.Username, database.FormatTime(now)); err != nil {
		slogAllowlistError("add from page", err)
		h.renderAllowlistPageError(w, r, http.StatusConflict, "admin.allowlist.duplicate")
		return
	}
	if err := h.reloadAllowlist(r); err != nil {
		slogAllowlistError("reload after page add", err)
		h.renderAllowlistPageError(w, r, http.StatusInternalServerError, "admin.allowlist.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.ip_allowlisted", admin.Username, map[string]any{
		"cidr": cidr, "description": description, "added_by": admin.Username,
	}, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/allowlist?added=1")
}

func (h *Handler) removeAllowlistPageEntry(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil {
		h.renderAllowlistPageError(w, r, http.StatusNotFound, "admin.allowlist.not_found")
		return
	}
	cidr, err := config.NormalizeAllowlistCIDR(string(decoded))
	if err != nil || h.securityDB == nil || h.allowlistLookup == nil {
		h.renderAllowlistPageError(w, r, http.StatusNotFound, "admin.allowlist.not_found")
		return
	}
	h.allowlistMu.Lock()
	defer h.allowlistMu.Unlock()
	index := -1
	for i, entry := range h.config.Server.Security.Allowlist {
		if entry.CIDR == cidr {
			index = i
			break
		}
	}
	if index >= 0 {
		previous := append([]config.AllowlistEntry(nil), h.config.Server.Security.Allowlist...)
		h.config.Server.Security.Allowlist = append(h.config.Server.Security.Allowlist[:index], h.config.Server.Security.Allowlist[index+1:]...)
		if err := h.config.Save(); err != nil {
			h.config.Server.Security.Allowlist = previous
			h.renderAllowlistPageError(w, r, http.StatusInternalServerError, "admin.allowlist.save_error")
			return
		}
	} else {
		result, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
			`DELETE FROM allowlist_entries WHERE cidr = ?`, cidr)
		if err != nil {
			slogAllowlistError("remove from page", err)
			h.renderAllowlistPageError(w, r, http.StatusInternalServerError, "admin.allowlist.save_error")
			return
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			h.renderAllowlistPageError(w, r, http.StatusNotFound, "admin.allowlist.not_found")
			return
		}
	}
	if err := h.reloadAllowlist(r); err != nil {
		slogAllowlistError("reload after page remove", err)
		h.renderAllowlistPageError(w, r, http.StatusInternalServerError, "admin.allowlist.save_error")
		return
	}
	h.auditAPI(r.Context(), "security.ip_allowlist_removed", admin.Username, map[string]any{
		"cidr": cidr, "removed_by": admin.Username,
	}, true)
	redirect(w, r, h.config.AdminBasePath()+"/security/allowlist?removed=1")
}

func (h *Handler) checkAllowlistPageIP(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if parseForm(r) != nil {
		h.renderAllowlistPageError(w, r, http.StatusBadRequest, "admin.allowlist.invalid_ip")
		return
	}
	ip := strings.TrimSpace(r.PostFormValue("ip"))
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		h.renderAllowlistPageError(w, r, http.StatusUnprocessableEntity, "admin.allowlist.invalid_ip")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/allowlist?ip="+url.QueryEscape(addr.String()))
}

func (h *Handler) renderAllowlistPageError(w http.ResponseWriter, r *http.Request, status int, key string) {
	data := allowlistPageData{Error: h.translate(w, r, key)}
	admin, _ := h.currentAdmin(r)
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	if entries, err := h.listAllowlistEntries(r); err == nil {
		for _, entry := range entries {
			formatted := formatAdminAgentTime(entry.AddedAt, lang, zone, dateFormat, timeFormat)
			data.Entries = append(data.Entries, allowlistPageEntry{
				ID: base64.RawURLEncoding.EncodeToString([]byte(entry.CIDR)), CIDR: entry.CIDR,
				Description: entry.Description, AddedBy: entry.AddedBy,
				AddedAtDisplay: formatted.Display, AddedAtRFC3339: formatted.RFC3339,
			})
		}
	}
	page := h.page(w, r, h.translate(w, r, "admin.allowlist.title"), data)
	if h.templates == nil {
		http.Error(w, data.Error, status)
		return
	}
	if err := h.templates.Render(w, status, "adminallowlist", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
