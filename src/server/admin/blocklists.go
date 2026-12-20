package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/security"
)

type blocklistSourceView struct {
	Name               string `json:"id"`
	Type               string `json:"type"`
	URL                string `json:"url"`
	Format             string `json:"format"`
	Enabled            bool   `json:"enabled"`
	RuleCount          int    `json:"rule_count"`
	RuleCountDisplay   string `json:"-"`
	LastUpdated        string `json:"last_updated"`
	LastUpdatedDisplay string `json:"-"`
	LastError          string `json:"last_error"`
	FileSize           int64  `json:"file_size"`
	FileSizeDisplay    string `json:"-"`
	ReadOnly           bool   `json:"read_only,omitempty"`
}

type blocklistUpdateResult struct {
	Name      string `json:"id"`
	Status    string `json:"status"`
	ErrorCode string `json:"error_code,omitempty"`
}

func (h *Handler) apiBlocklists(w http.ResponseWriter, r *http.Request) {
	operatorHash := security.HashToken(h.config.Server.Token)
	auth, ok := h.authorizeAdminAPI(w, r, operatorHash)
	if !ok {
		return
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, h.config.APIBasePath()+"/server/"+strings.TrimPrefix(h.config.AdminBasePath(), "/server/")+"/network/blocklists"), "/")
	if path == "" {
		switch r.Method {
		case http.MethodGet:
			_ = apierror.SendOK(w, h.blocklistSummary())
		case http.MethodPatch:
			if !h.blocklistWriteAllowed(w, auth) {
				return
			}
			h.apiPatchBlocklistSettings(w, r, auth)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
		return
	}
	parts := strings.Split(path, "/")
	switch {
	case len(parts) == 1 && parts[0] == "stats" && r.Method == http.MethodGet:
		_ = apierror.SendOK(w, h.blocklistStats())
	case len(parts) == 2 && parts[0] == "check" && r.Method == http.MethodGet:
		h.apiCheckBlocklistIP(w, parts[1])
	case len(parts) == 1 && parts[0] == "sources" && r.Method == http.MethodPost:
		if h.blocklistWriteAllowed(w, auth) {
			h.apiAddBlocklistSource(w, r, auth)
		}
	case len(parts) == 2 && parts[0] == "sources" && r.Method == http.MethodPatch:
		if h.blocklistWriteAllowed(w, auth) {
			h.apiPatchBlocklistSource(w, r, auth, parts[1])
		}
	case len(parts) == 2 && parts[0] == "sources" && r.Method == http.MethodDelete:
		if h.blocklistWriteAllowed(w, auth) {
			h.apiDeleteBlocklistSource(w, r, auth, parts[1])
		}
	case len(parts) == 1 && parts[0] == "update" && r.Method == http.MethodPost:
		if h.blocklistWriteAllowed(w, auth) {
			h.apiUpdateBlocklists(w, r, auth, "")
		}
	case len(parts) == 2 && parts[0] == "update" && r.Method == http.MethodPost:
		if h.blocklistWriteAllowed(w, auth) {
			h.apiUpdateBlocklists(w, r, auth, parts[1])
		}
	default:
		w.Header().Set("Allow", "GET, PATCH, POST, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	}
}

func (h *Handler) blocklistWriteAllowed(w http.ResponseWriter, auth apiTokenAuth) bool {
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return false
	}
	return true
}

func (h *Handler) blocklistSources() []blocklist.Source {
	sources := []blocklist.Source{blocklist.BuiltinSource()}
	for _, item := range h.config.Server.Security.Blocklists.ExtraSources {
		sources = append(sources, blocklist.Source{
			ID: item.ID, Type: item.Type, URL: item.URL, Format: item.Format,
			Enabled: item.Enabled == nil || *item.Enabled,
		})
	}
	return sources
}

func (h *Handler) blocklistSummary() map[string]any {
	settings := h.config.Server.Security.Blocklists
	statuses := map[string]blocklist.SourceStatus{}
	if h.blocklists != nil && h.blocklists.Current() != nil {
		for _, status := range h.blocklists.Current().Status() {
			statuses[status.ID] = status
		}
	}
	sources := h.blocklistSources()
	views := make([]blocklistSourceView, 0, len(sources))
	var totalRules int
	var active int
	var latest string
	var blockedToday uint64
	if h.blocklists != nil {
		blockedToday = h.blocklists.BlockedToday()
	}
	for _, status := range statuses {
		if status.Loaded {
			totalRules += status.EntryCount
			active++
		}
		if !status.LastUpdate.IsZero() {
			updated := status.LastUpdate.UTC().Format("2006-01-02T15:04:05Z")
			if updated > latest {
				latest = updated
			}
		}
	}
	for _, source := range sources {
		status := statuses[source.ID]
		updated := ""
		if !status.LastUpdate.IsZero() {
			updated = status.LastUpdate.UTC().Format("2006-01-02T15:04:05Z")
			if updated > latest {
				latest = updated
			}
		}
		format := source.Format
		if format == "" {
			format = blocklist.FormatAuto
		}
		views = append(views, blocklistSourceView{
			Name: source.ID, Type: source.Type, URL: source.URL, Format: format,
			Enabled: source.Enabled, RuleCount: status.EntryCount, LastUpdated: updated,
			LastError: status.LastError, ReadOnly: source.ID == blocklist.BuiltinID,
		})
		if h.blocklists != nil {
			views[len(views)-1].FileSize = h.blocklists.SourceFileSize(source.ID)
		}
	}
	if !settings.Enabled {
		active = 0
		totalRules = 0
		latest = ""
		blockedToday = 0
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].ReadOnly != views[j].ReadOnly {
			return views[i].ReadOnly
		}
		return views[i].Name < views[j].Name
	})
	return map[string]any{
		"enabled": settings.Enabled, "auto_update": settings.AutoUpdate,
		"action": settings.Action, "reject_message": settings.RejectMessage,
		"log_blocked": settings.LogBlocked, "total_sources": len(views),
		"active_sources": active, "total_rules": totalRules,
		"last_updated": latest, "blocked_today": blockedToday, "sources": views,
	}
}

func (h *Handler) blocklistStats() map[string]any {
	summary := h.blocklistSummary()
	return map[string]any{
		"enabled": summary["enabled"], "total_sources": summary["total_sources"],
		"active_sources": summary["active_sources"], "total_rules": summary["total_rules"],
		"last_updated": summary["last_updated"], "blocked_today": summary["blocked_today"],
	}
}

func (h *Handler) apiCheckBlocklistIP(w http.ResponseWriter, value string) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var sourceIDs []string
	var matchedRange string
	if h.config.Server.Security.Blocklists.Enabled && h.blocklists != nil && h.blocklists.Current() != nil {
		sourceIDs, matchedRange = h.blocklists.Current().MatchIPDetails(address.String())
	}
	_ = apierror.SendOK(w, map[string]any{
		"ip": address.Unmap().String(), "blocked": len(sourceIDs) > 0,
		"matched_lists": sourceIDs, "matched_range": matchedRange,
	})
}

type blocklistSettingsPatch struct {
	Enabled       *bool   `json:"enabled"`
	AutoUpdate    *bool   `json:"auto_update"`
	Action        *string `json:"action"`
	RejectMessage *string `json:"reject_message"`
	LogBlocked    *bool   `json:"log_blocked"`
}

func (h *Handler) apiPatchBlocklistSettings(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	var input blocklistSettingsPatch
	if !decodeBlocklistJSON(w, r, &input) {
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	if input.Enabled != nil {
		settings.Enabled = *input.Enabled
	}
	if input.AutoUpdate != nil {
		settings.AutoUpdate = *input.AutoUpdate
	}
	if input.Action != nil {
		settings.Action = *input.Action
	}
	if input.RejectMessage != nil {
		settings.RejectMessage = *input.RejectMessage
	}
	if input.LogBlocked != nil {
		settings.LogBlocked = *input.LogBlocked
	}
	if !validBlocklistSettings(settings) {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if err := h.saveBlocklistSettings(settings); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditBlocklist(r.Context(), "blocklist.settings_updated", auth, map[string]any{"enabled": settings.Enabled})
	_ = apierror.SendOK(w, h.blocklistSummary())
}

type blocklistSourceCreate struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	URL     string `json:"url"`
	Format  string `json:"format"`
	Enabled *bool  `json:"enabled"`
}

func (h *Handler) apiAddBlocklistSource(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if h.blocklists == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	var input blocklistSourceCreate
	if !decodeBlocklistJSON(w, r, &input) {
		return
	}
	if input.ID == "" || !validBlocklistSourceID(input.ID) {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	format := input.Format
	if format == "" {
		format = blocklist.FormatAuto
	}
	source := blocklist.Source{ID: input.ID, Type: input.Type, URL: input.URL, Format: format, Enabled: enabled}
	if err := h.blocklists.ValidateSource(r.Context(), source); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	for _, existing := range settings.ExtraSources {
		if existing.ID == source.ID {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
			return
		}
	}
	settings.ExtraSources = append(settings.ExtraSources, config.SecurityBlocklistSource{
		ID: source.ID, Type: source.Type, URL: source.URL, Format: format,
		Enabled: &enabled,
	})
	if err := h.saveBlocklistSettings(settings); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditBlocklist(r.Context(), "blocklist.source_added", auth, map[string]any{"id": source.ID})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: h.blocklistSource(source.ID)})
}

type blocklistSourcePatch struct {
	Enabled *bool   `json:"enabled"`
	Type    *string `json:"type"`
	URL     *string `json:"url"`
	Format  *string `json:"format"`
	ID      *string `json:"id"`
}

func (h *Handler) apiPatchBlocklistSource(w http.ResponseWriter, r *http.Request, auth apiTokenAuth, id string) {
	if h.blocklists == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	if id == blocklist.BuiltinID {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	var input blocklistSourcePatch
	if !decodeBlocklistJSON(w, r, &input) {
		return
	}
	if input.ID != nil || input.Enabled == nil && input.Type == nil && input.URL == nil && input.Format == nil {
		if input.ID != nil {
			sendBlocklistUnprocessable(w)
			return
		}
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	index := -1
	for i := range settings.ExtraSources {
		if settings.ExtraSources[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	item := &settings.ExtraSources[index]
	previousType, previousFormat := item.Type, item.Format
	if input.Enabled != nil {
		value := *input.Enabled
		item.Enabled = &value
	}
	if input.Type != nil {
		item.Type = *input.Type
	}
	if input.URL != nil {
		item.URL = *input.URL
	}
	if input.Format != nil {
		item.Format = *input.Format
	}
	source := blocklist.Source{ID: item.ID, Type: item.Type, URL: item.URL, Format: item.Format, Enabled: item.Enabled == nil || *item.Enabled}
	if err := h.blocklists.ValidateSource(r.Context(), source); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if (previousType != item.Type || previousFormat != item.Format) && h.blocklists.ValidateStoredSource(source) != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if err := h.saveBlocklistSettings(settings); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditBlocklist(r.Context(), "blocklist.source_updated", auth, map[string]any{"id": id})
	_ = apierror.SendOK(w, h.blocklistSource(id))
}

func (h *Handler) apiDeleteBlocklistSource(w http.ResponseWriter, r *http.Request, auth apiTokenAuth, id string) {
	if id == blocklist.BuiltinID {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	settings := cloneBlocklistSettings(h.config.Server.Security.Blocklists)
	index := -1
	for i := range settings.ExtraSources {
		if settings.ExtraSources[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	settings.ExtraSources = append(settings.ExtraSources[:index], settings.ExtraSources[index+1:]...)
	if err := h.persistBlocklistSettings(settings); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if h.retireBlocklistSource != nil {
		if err := h.retireBlocklistSource(id); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.reloadBlocklists != nil {
			h.reloadBlocklists()
		}
	} else if h.reloadBlocklists != nil {
		h.reloadBlocklists()
	}
	h.auditBlocklist(r.Context(), "blocklist.source_removed", auth, map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

type blocklistUpdateRequest struct {
	Force *bool `json:"force"`
}

func (h *Handler) apiUpdateBlocklists(w http.ResponseWriter, r *http.Request, auth apiTokenAuth, id string) {
	if h.blocklists == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	var input blocklistUpdateRequest
	if !decodeOptionalBlocklistJSON(w, r, &input) {
		return
	}
	force := input.Force != nil && *input.Force
	sources := h.blocklistSources()
	if !h.config.Server.Security.Blocklists.Enabled {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	var selected []blocklist.Source
	if id != "" {
		for _, source := range sources {
			if source.ID == id && source.Enabled {
				selected = append(selected, source)
				break
			}
		}
		if len(selected) == 0 {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
	} else {
		for _, source := range sources {
			if source.Enabled {
				selected = append(selected, source)
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*60*1e9)
	defer cancel()
	results := make([]blocklistUpdateResult, 0, len(selected))
	for _, source := range selected {
		status, err := h.blocklists.Update(ctx, source, force)
		result := blocklistUpdateResult{Name: source.ID, Status: "ok"}
		if err != nil {
			result.Status = "error"
			result.ErrorCode = status.LastError
		}
		results = append(results, result)
		if err != nil {
			h.auditBlocklist(r.Context(), "blocklist.update_failed", auth, map[string]any{"id": source.ID, "error": status.LastError})
		} else {
			h.auditBlocklist(r.Context(), "blocklist.updated", auth, map[string]any{"id": source.ID, "rule_count": status.EntryCount})
		}
	}
	health.RefreshRegistered()
	_ = apierror.SendOK(w, map[string]any{"started": true, "results": results})
}

func (h *Handler) blocklistSource(id string) blocklistSourceView {
	for _, source := range h.blocklistSources() {
		if source.ID != id {
			continue
		}
		view := blocklistSourceView{Name: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled, ReadOnly: source.ID == blocklist.BuiltinID}
		if view.Format == "" {
			view.Format = blocklist.FormatAuto
		}
		if h.blocklists != nil {
			view.FileSize = h.blocklists.SourceFileSize(source.ID)
			if current := h.blocklists.Current(); current != nil {
				for _, status := range current.Status() {
					if status.ID == source.ID {
						view.RuleCount = status.EntryCount
						view.LastError = status.LastError
						if !status.LastUpdate.IsZero() {
							view.LastUpdated = status.LastUpdate.UTC().Format("2006-01-02T15:04:05Z")
						}
					}
				}
			}
		}
		return view
	}
	return blocklistSourceView{}
}

func (h *Handler) saveBlocklistSettings(settings config.SecurityBlocklists) error {
	if err := h.persistBlocklistSettings(settings); err != nil {
		return err
	}
	if h.reloadBlocklists != nil {
		h.reloadBlocklists()
	}
	return nil
}

func (h *Handler) persistBlocklistSettings(settings config.SecurityBlocklists) error {
	if !validBlocklistSettings(settings) {
		return errors.New("invalid blocklist settings")
	}
	candidate := *h.config
	candidate.Server.Security.Blocklists = cloneBlocklistSettings(settings)
	if err := candidate.Save(); err != nil {
		return err
	}
	h.config.Server.Security.Blocklists = cloneBlocklistSettings(settings)
	return nil
}

func cloneBlocklistSettings(settings config.SecurityBlocklists) config.SecurityBlocklists {
	clone := settings
	clone.ExtraSources = append([]config.SecurityBlocklistSource(nil), settings.ExtraSources...)
	for i := range clone.ExtraSources {
		if settings.ExtraSources[i].Enabled != nil {
			value := *settings.ExtraSources[i].Enabled
			clone.ExtraSources[i].Enabled = &value
		}
	}
	return clone
}

func validBlocklistSettings(settings config.SecurityBlocklists) bool {
	if settings.Action != "reject" && settings.Action != "drop" || len(settings.RejectMessage) > 512 || !utf8.ValidString(settings.RejectMessage) {
		return false
	}
	seen := map[string]struct{}{blocklist.BuiltinID: {}}
	for _, item := range settings.ExtraSources {
		if !validBlocklistSourceID(item.ID) {
			return false
		}
		if _, exists := seen[item.ID]; exists {
			return false
		}
		seen[item.ID] = struct{}{}
		enabled := item.Enabled == nil || *item.Enabled
		if err := validateBlocklistSource(blocklist.Source{
			ID: item.ID, Type: item.Type, URL: item.URL, Format: item.Format, Enabled: enabled,
		}); err != nil {
			return false
		}
	}
	return true
}

func validBlocklistSourceID(value string) bool {
	if len(value) == 0 || len(value) > 64 || (!isLowerASCII(value[0]) && !isDigitASCII(value[0])) {
		return false
	}
	for i := 1; i < len(value); i++ {
		ch := value[i]
		if !isLowerASCII(ch) && !isDigitASCII(ch) && ch != '_' && ch != '-' {
			return false
		}
	}
	return value != blocklist.BuiltinID
}

func isLowerASCII(ch byte) bool {
	return ch >= 'a' && ch <= 'z'
}

func isDigitASCII(ch byte) bool {
	return ch >= '0' && ch <= '9'
}

func validateBlocklistSource(source blocklist.Source) error {
	if source.Type != blocklist.TypeIP && source.Type != blocklist.TypeDomain {
		return errors.New("invalid blocklist type")
	}
	if source.Format != blocklist.FormatAuto && source.Format != blocklist.FormatPlain && source.Format != blocklist.FormatCIDR && source.Format != blocklist.FormatHosts {
		return errors.New("invalid blocklist format")
	}
	if source.Type == blocklist.TypeDomain && (source.Format == blocklist.FormatCIDR || source.Format == blocklist.FormatHosts) {
		return errors.New("invalid blocklist format for source type")
	}
	parsed, err := url.Parse(source.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("invalid blocklist source URL")
	}
	return nil
}

func decodeBlocklistJSON(w http.ResponseWriter, r *http.Request, output any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			sendBlocklistTooLarge(w)
			return false
		}
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			sendBlocklistTooLarge(w)
			return false
		}
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	return true
}

func decodeOptionalBlocklistJSON(w http.ResponseWriter, r *http.Request, output any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			sendBlocklistTooLarge(w)
			return false
		}
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	return true
}

func sendBlocklistUnprocessable(w http.ResponseWriter) {
	response := apierror.New(apierror.CodeValidationFailed)
	response.HTTPStatusCode = http.StatusUnprocessableEntity
	_ = apierror.SendError(w, response)
}

func sendBlocklistTooLarge(w http.ResponseWriter) {
	response := apierror.New(apierror.CodeBadRequest)
	response.HTTPStatusCode = http.StatusRequestEntityTooLarge
	_ = apierror.SendError(w, response)
}

func (h *Handler) auditBlocklist(ctx context.Context, event string, auth apiTokenAuth, details map[string]any) {
	if h.audit == nil && h.auditContext == nil {
		return
	}
	actor := "operator"
	if !auth.operator {
		if admin, err := h.svc.store.AdminByID(context.Background(), auth.adminID); err == nil {
			actor = admin.Username
		} else {
			actor = "api"
		}
	}
	h.auditAPI(ctx, event, actor, details, true)
}
