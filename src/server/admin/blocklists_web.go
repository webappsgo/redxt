package admin

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/blocklist"
	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
)

type blocklistPageData struct {
	Enabled             bool
	AutoUpdate          bool
	Action              string
	RejectMessage       string
	LogBlocked          bool
	TotalRules          int
	TotalRulesDisplay   string
	BlockedToday        uint64
	BlockedTodayDisplay string
	LastUpdated         string
	LastUpdatedDisplay  string
	Sources             []blocklistSourceView
	IPCheck             string
	IPBlocked           bool
	IPMatches           []string
	IPRange             string
	Error               string
}

func (h *Handler) blocklistPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := h.blocklistPageData(r.URL.Query().Get("ip"))
	page := h.page(w, r, h.translate(w, r, "admin_blocklists.title"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_blocklists.saved")
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.templates.Render(w, http.StatusOK, "adminblocklists", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) blocklistPageData(ip string) blocklistPageData {
	settings := h.config.Server.Security.Blocklists
	data := blocklistPageData{
		Enabled: settings.Enabled, AutoUpdate: settings.AutoUpdate,
		Action: settings.Action, RejectMessage: settings.RejectMessage,
		LogBlocked: settings.LogBlocked, IPCheck: ip,
	}
	var statuses []blocklist.SourceStatus
	var snapshot *blocklist.Snapshot
	if h.blocklists != nil {
		snapshot = h.blocklists.Current()
		if snapshot != nil {
			statuses = snapshot.Status()
		}
		data.BlockedToday = h.blocklists.BlockedToday()
	}
	statusByID := make(map[string]blocklist.SourceStatus, len(statuses))
	for _, status := range statuses {
		statusByID[status.ID] = status
		if settings.Enabled && status.Loaded {
			data.TotalRules += status.EntryCount
		}
		if settings.Enabled && !status.LastUpdate.IsZero() {
			updated := status.LastUpdate.UTC().Format("2006-01-02T15:04:05Z")
			if updated > data.LastUpdated {
				data.LastUpdated = updated
			}
		}
	}
	if !settings.Enabled {
		data.BlockedToday = 0
	}
	for _, source := range h.blocklistSources() {
		status := statusByID[source.ID]
		format := source.Format
		if format == "" {
			format = blocklist.FormatAuto
		}
		view := blocklistSourceView{
			Name: source.ID, Type: source.Type, URL: source.URL, Format: format,
			Enabled: source.Enabled, RuleCount: status.EntryCount,
			LastError: status.LastError, ReadOnly: source.ID == blocklist.BuiltinID,
		}
		if !status.LastUpdate.IsZero() {
			view.LastUpdated = status.LastUpdate.UTC().Format("2006-01-02T15:04:05Z")
		}
		if h.blocklists != nil {
			view.FileSize = h.blocklists.SourceFileSize(source.ID)
		}
		data.Sources = append(data.Sources, view)
	}
	if ip != "" && settings.Enabled && snapshot != nil {
		if address, err := netip.ParseAddr(ip); err == nil && address.Zone() == "" {
			data.IPMatches, data.IPRange = snapshot.MatchIPDetails(address.String())
			data.IPBlocked = len(data.IPMatches) > 0
		}
	}
	return data
}

func (h *Handler) saveBlocklistPageSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBlocklistPageError(w, r, http.StatusBadRequest, "admin_blocklists.save_error")
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	settings.Enabled = formChecked(r, "enabled")
	settings.AutoUpdate = formChecked(r, "auto_update")
	settings.Action = strings.TrimSpace(r.PostFormValue("action"))
	settings.RejectMessage = r.PostFormValue("reject_message")
	settings.LogBlocked = formChecked(r, "log_blocked")
	if err := h.saveBlocklistSettings(settings); err != nil {
		h.renderBlocklistPageError(w, r, http.StatusUnprocessableEntity, "admin_blocklists.save_error")
		return
	}
	h.auditBlocklistWeb("blocklist.settings_updated", admin.Username, map[string]any{"enabled": settings.Enabled}, true)
	redirect(w, r, h.config.AdminBasePath()+"/network/blocklists?saved=1")
}

func (h *Handler) addBlocklistPageSource(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.blocklists == nil || parseForm(r) != nil {
		h.renderBlocklistPageError(w, r, http.StatusBadRequest, "admin_blocklists.save_error")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("id"))
	format := strings.TrimSpace(r.PostFormValue("format"))
	if format == "" {
		format = blocklist.FormatAuto
	}
	enabled := true
	if r.PostForm.Has("enabled") {
		enabled = formChecked(r, "enabled")
	}
	if !validBlocklistSourceID(name) {
		h.renderBlocklistPageError(w, r, http.StatusUnprocessableEntity, "admin_blocklists.invalid_source")
		return
	}
	source := blocklist.Source{
		ID: name, Type: strings.TrimSpace(r.PostFormValue("type")),
		URL: strings.TrimSpace(r.PostFormValue("url")), Format: format, Enabled: enabled,
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := h.blocklists.ValidateSource(ctx, source); err != nil {
		h.renderBlocklistPageError(w, r, http.StatusUnprocessableEntity, "admin_blocklists.invalid_source")
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	for _, item := range settings.ExtraSources {
		if item.ID == name {
			h.renderBlocklistPageError(w, r, http.StatusConflict, "admin_blocklists.duplicate_source")
			return
		}
	}
	settings.ExtraSources = append(settings.ExtraSources, config.SecurityBlocklistSource{
		ID: name, Type: source.Type, URL: source.URL, Format: format, Enabled: &enabled,
	})
	if err := h.saveBlocklistSettings(settings); err != nil {
		h.renderBlocklistPageError(w, r, http.StatusInternalServerError, "admin_blocklists.save_error")
		return
	}
	h.auditBlocklistWeb("blocklist.source_added", admin.Username, map[string]any{"name": name}, true)
	redirect(w, r, h.config.AdminBasePath()+"/network/blocklists?saved=1")
}

func (h *Handler) updateBlocklistPageSourceSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if parseForm(r) != nil {
		h.renderBlocklistPageError(w, r, http.StatusBadRequest, "admin_blocklists.save_error")
		return
	}
	id := r.PathValue("id")
	if id == blocklist.BuiltinID {
		h.renderBlocklistPageError(w, r, http.StatusForbidden, "admin_blocklists.builtin_read_only")
		return
	}
	typeValue := strings.TrimSpace(r.PostFormValue("type"))
	format := strings.TrimSpace(r.PostFormValue("format"))
	if format == "" {
		format = blocklist.FormatAuto
	}
	enabled := formChecked(r, "enabled")
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	var source *config.SecurityBlocklistSource
	for i := range settings.ExtraSources {
		if settings.ExtraSources[i].ID == id {
			source = &settings.ExtraSources[i]
			break
		}
	}
	if source == nil {
		h.renderBlocklistPageError(w, r, http.StatusNotFound, "admin_blocklists.save_error")
		return
	}
	updated := blocklist.Source{ID: id, Type: typeValue, URL: strings.TrimSpace(r.PostFormValue("url")), Format: format, Enabled: enabled}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if h.blocklists == nil || h.blocklists.ValidateSource(ctx, updated) != nil {
		h.renderBlocklistPageError(w, r, http.StatusUnprocessableEntity, "admin_blocklists.invalid_source")
		return
	}
	source.Type, source.URL, source.Format, source.Enabled = updated.Type, updated.URL, updated.Format, &updated.Enabled
	if err := h.saveBlocklistSettings(settings); err != nil {
		h.renderBlocklistPageError(w, r, http.StatusInternalServerError, "admin_blocklists.save_error")
		return
	}
	h.auditBlocklistWeb("blocklist.source_updated", admin.Username, map[string]any{"name": id, "enabled": enabled}, true)
	redirect(w, r, h.config.AdminBasePath()+"/network/blocklists?saved=1")
}

func (h *Handler) removeBlocklistPageSource(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if parseForm(r) != nil || strings.TrimSpace(r.PostFormValue("confirm")) != r.PathValue("id") {
		h.renderBlocklistPageError(w, r, http.StatusUnprocessableEntity, "admin_blocklists.save_error")
		return
	}
	id := r.PathValue("id")
	if id == blocklist.BuiltinID {
		h.renderBlocklistPageError(w, r, http.StatusForbidden, "admin_blocklists.builtin_read_only")
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	if !removeBlocklistSource(&settings, id) {
		h.renderBlocklistPageError(w, r, http.StatusNotFound, "admin_blocklists.save_error")
		return
	}
	if err := h.persistBlocklistSettings(settings); err != nil {
		h.renderBlocklistPageError(w, r, http.StatusInternalServerError, "admin_blocklists.save_error")
		return
	}
	if h.retireBlocklistSource != nil {
		if err := h.retireBlocklistSource(id); err != nil {
			h.renderBlocklistPageError(w, r, http.StatusInternalServerError, "admin_blocklists.save_error")
			return
		}
	}
	if h.reloadBlocklists != nil {
		h.reloadBlocklists()
	}
	h.auditBlocklistWeb("blocklist.source_removed", admin.Username, map[string]any{"name": id}, true)
	redirect(w, r, h.config.AdminBasePath()+"/network/blocklists?saved=1")
}

func (h *Handler) updateBlocklistPageSource(w http.ResponseWriter, r *http.Request) {
	h.updateBlocklistPage(w, r, r.PathValue("id"))
}

func (h *Handler) updateBlocklistPageSources(w http.ResponseWriter, r *http.Request) {
	h.updateBlocklistPage(w, r, "")
}

func (h *Handler) updateBlocklistPage(w http.ResponseWriter, r *http.Request, id string) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.blocklists == nil || !h.config.Server.Security.Blocklists.Enabled {
		h.renderBlocklistPageError(w, r, http.StatusServiceUnavailable, "admin_blocklists.update_error")
		return
	}
	sources := h.blocklistSources()
	var selected []blocklist.Source
	for _, source := range sources {
		if source.Enabled && (id == "" || source.ID == id) {
			selected = append(selected, source)
		}
	}
	if id != "" && len(selected) == 0 {
		h.renderBlocklistPageError(w, r, http.StatusNotFound, "admin_blocklists.update_error")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	for _, source := range selected {
		status, err := h.blocklists.Update(ctx, source, true)
		if err != nil {
			h.auditBlocklistWeb("blocklist.update_failed", admin.Username, map[string]any{"name": source.ID, "error": status.LastError}, false)
			h.renderBlocklistPageError(w, r, http.StatusBadGateway, "admin_blocklists.update_error")
			return
		}
		h.auditBlocklistWeb("blocklist.updated", admin.Username, map[string]any{"name": source.ID, "rule_count": status.EntryCount}, true)
	}
	health.RefreshRegistered()
	redirect(w, r, h.config.AdminBasePath()+"/network/blocklists?saved=1")
}

func (h *Handler) checkBlocklistPageIP(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if parseForm(r) != nil {
		h.renderBlocklistPageError(w, r, http.StatusBadRequest, "admin_blocklists.invalid_ip")
		return
	}
	ip := strings.TrimSpace(r.PostFormValue("ip"))
	address, err := netip.ParseAddr(ip)
	if err != nil || address.Zone() != "" {
		data := h.blocklistPageData(ip)
		data.Error = h.translate(w, r, "admin_blocklists.invalid_ip")
		h.renderBlocklistPage(w, r, data, http.StatusUnprocessableEntity)
		return
	}
	data := h.blocklistPageData(address.Unmap().String())
	h.renderBlocklistPage(w, r, data, http.StatusOK)
}

func (h *Handler) renderBlocklistPageError(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := h.blocklistPageData("")
	data.Error = h.translate(w, r, message)
	h.renderBlocklistPage(w, r, data, status)
}

func (h *Handler) renderBlocklistPage(w http.ResponseWriter, r *http.Request, data blocklistPageData, status int) {
	if admin, ok := h.currentAdmin(r); ok {
		lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
		data.TotalRulesDisplay = commonformat.CountInLanguage(int64(data.TotalRules), lang)
		data.BlockedTodayDisplay = commonformat.CountUint64InLanguage(data.BlockedToday, lang)
		data.LastUpdatedDisplay = blocklistTimestampDisplay(data.LastUpdated, lang, zone, dateFormat, timeFormat)
		for index := range data.Sources {
			source := &data.Sources[index]
			source.RuleCountDisplay = commonformat.CountInLanguage(int64(source.RuleCount), lang)
			source.FileSizeDisplay = commonformat.SizeInLanguage(source.FileSize, lang)
			source.LastUpdatedDisplay = blocklistTimestampDisplay(source.LastUpdated, lang, zone, dateFormat, timeFormat)
		}
	}
	if h.templates == nil {
		http.Error(w, data.Error, status)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_blocklists.title"), data)
	page.Error = data.Error
	if err := h.templates.Render(w, status, "adminblocklists", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func blocklistTimestampDisplay(value, lang string, zone *time.Location, dateFormat, timeFormat string) string {
	if value == "" {
		return ""
	}
	timestamp, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return ""
	}
	return formatAdminAgentTime(timestamp, lang, zone, dateFormat, timeFormat).Display
}

func formChecked(r *http.Request, name string) bool {
	for _, raw := range r.PostForm[name] {
		value := strings.ToLower(strings.TrimSpace(raw))
		if value == "1" || value == "on" || value == "true" {
			return true
		}
	}
	return false
}

func removeBlocklistSource(settings *config.SecurityBlocklists, id string) bool {
	for index := range settings.ExtraSources {
		if settings.ExtraSources[index].ID == id {
			settings.ExtraSources = append(settings.ExtraSources[:index], settings.ExtraSources[index+1:]...)
			return true
		}
	}
	return false
}

func (h *Handler) auditBlocklistWeb(event, actor string, details map[string]any, success bool) {
	if h.audit != nil {
		h.audit(event, actor, details, success)
	}
}
