package admin

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/template"
)

type announcementFormData struct {
	Enabled  bool
	Messages []announcementAdminItem
	ErrorKey string
}

type announcementAdminItem struct {
	ID, Type, Title, Message, Start, End string
	Dismissible                          bool
}

func (h *Handler) activeAnnouncementViews(r *http.Request, now time.Time) []template.AnnouncementView {
	settings := h.config.Web.Announcements
	if !settings.Enabled {
		return []template.AnnouncementView{}
	}
	dismissed := make(map[string]struct{})
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil && len(cookie.Value) <= 4096 {
		for _, encoded := range strings.Split(cookie.Value, ",") {
			id, err := url.QueryUnescape(encoded)
			if err == nil && id != "" {
				dismissed[id] = struct{}{}
			}
		}
	}
	active := make([]template.AnnouncementView, 0, len(settings.Messages))
	for _, message := range settings.Messages {
		if _, ok := dismissed[message.ID]; ok {
			continue
		}
		start, startErr := time.Parse(time.RFC3339, message.Start)
		end, endErr := time.Parse(time.RFC3339, message.End)
		if startErr != nil || endErr != nil || now.Before(start) || !now.Before(end) {
			continue
		}
		active = append(active, template.AnnouncementView{ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message, Dismissible: message.Dismissible})
	}
	return active
}

func (h *Handler) announcementsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := announcementFormData{Enabled: h.config.Web.Announcements.Enabled, Messages: make([]announcementAdminItem, 0, len(h.config.Web.Announcements.Messages))}
	for _, message := range h.config.Web.Announcements.Messages {
		data.Messages = append(data.Messages, announcementAdminItem{ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message, Start: announcementDateInput(message.Start), End: announcementDateInput(message.End), Dismissible: message.Dismissible})
	}
	title := h.translate(w, r, "admin_announcements.title")
	page := h.page(w, r, title, data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminannouncements", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_announcements.errors.invalid_form"), http.StatusBadRequest)
		return
	}
	data := announcementFormData{Enabled: r.PostFormValue("enabled") == "on"}
	ids, types := r.PostForm["id"], r.PostForm["type"]
	titles, messages := r.PostForm["title"], r.PostForm["message"]
	starts, ends := r.PostForm["start"], r.PostForm["end"]
	count := len(ids)
	if count > 100 || len(types) != count || len(titles) != count || len(messages) != count || len(starts) != count || len(ends) != count {
		data.ErrorKey = "admin_announcements.errors.fields_mismatch"
		h.renderAnnouncementError(w, r, data)
		return
	}
	removeValue := r.PostFormValue("delete")
	removeIndex := -1
	if removeValue != "" {
		parsed, err := strconv.Atoi(removeValue)
		if err != nil || parsed < 0 || parsed >= count {
			http.Error(w, h.translate(w, r, "admin_announcements.errors.invalid_index"), http.StatusBadRequest)
			return
		}
		removeIndex = parsed
	}
	for i := range ids {
		if i == removeIndex {
			continue
		}
		start, errStart := parseAnnouncementDate(starts[i])
		end, errEnd := parseAnnouncementDate(ends[i])
		if errStart != nil || errEnd != nil {
			data.ErrorKey = "admin_announcements.errors.invalid_dates"
			h.renderAnnouncementError(w, r, data)
			return
		}
		data.Messages = append(data.Messages, announcementAdminItem{ID: strings.TrimSpace(ids[i]), Type: types[i], Title: strings.TrimSpace(titles[i]), Message: strings.TrimSpace(messages[i]), Start: announcementDateInput(start), End: announcementDateInput(end), Dismissible: r.PostFormValue("dismissible_"+strconv.Itoa(i)) == "on"})
	}
	if r.PostFormValue("add") == "1" {
		data.Messages = append(data.Messages, announcementAdminItem{Type: "info", Dismissible: true})
		title := h.translate(w, r, "admin_announcements.title")
		page := h.page(w, r, title, data)
		if err := h.templates.Render(w, http.StatusOK, "adminannouncements", page); err != nil {
			http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		}
		return
	}
	announcements := make([]config.Announcement, 0, len(data.Messages))
	for _, item := range data.Messages {
		start, _ := parseAnnouncementDate(item.Start)
		end, _ := parseAnnouncementDate(item.End)
		announcements = append(announcements, config.Announcement{ID: item.ID, Type: item.Type, Title: item.Title, Message: item.Message, Start: start, End: end, Dismissible: item.Dismissible})
	}
	if err := config.ValidateAnnouncements(config.SiteAnnouncements{Enabled: data.Enabled, Messages: announcements}); err != nil {
		data.ErrorKey = "admin_announcements.errors.invalid_configuration"
		h.renderAnnouncementError(w, r, data)
		return
	}
	previous := h.config.Web.Announcements
	h.config.Web.Announcements = config.SiteAnnouncements{Enabled: data.Enabled, Messages: announcements}
	if err := h.config.Save(); err != nil {
		h.config.Web.Announcements = previous
		http.Error(w, h.translate(w, r, "admin_announcements.errors.save_failed"), http.StatusInternalServerError)
		return
	}
	if h.audit != nil {
		admin, _ := h.currentAdmin(r)
		h.audit("config.updated", admin.Username, map[string]any{"section": "web.announcements"}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/announcements?saved=1")
}

func announcementDateInput(value string) string {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04")
}

func (h *Handler) renderAnnouncementError(w http.ResponseWriter, r *http.Request, data announcementFormData) {
	title := h.translate(w, r, "admin_announcements.title")
	page := h.page(w, r, title, data)
	if err := h.templates.Render(w, http.StatusUnprocessableEntity, "adminannouncements", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func parseAnnouncementDate(value string) (string, error) {
	if value == "" {
		return "", io.ErrUnexpectedEOF
	}
	t, err := time.Parse("2006-01-02T15:04", value)
	if err != nil {
		t, err = time.Parse(time.RFC3339, value)
	}
	if err != nil {
		return "", err
	}
	return t.UTC().Format(time.RFC3339), nil
}

type apiAnnouncementsRequest struct {
	Web *struct {
		Announcements *config.SiteAnnouncements `json:"announcements"`
	} `json:"web"`
}

func (h *Handler) apiAnnouncements(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		_ = apierror.SendOK(w, map[string]any{"web": map[string]any{"announcements": h.config.Web.Announcements}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	var request apiAnnouncementsRequest
	if err = decoder.Decode(&request); err != nil || request.Web == nil || request.Web.Announcements == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err = config.ValidateAnnouncements(*request.Web.Announcements); err != nil {
		_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: h.translate(w, r, "admin_announcements.errors.invalid_configuration"), HTTPStatusCode: http.StatusUnprocessableEntity})
		return
	}
	previous := h.config.Web.Announcements
	h.config.Web.Announcements = *request.Web.Announcements
	if h.config.Web.Announcements.Messages == nil {
		h.config.Web.Announcements.Messages = []config.Announcement{}
	}
	if err = h.config.Save(); err != nil {
		h.config.Web.Announcements = previous
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"section": "web.announcements"}, true)
	_ = apierror.SendOK(w, map[string]any{"web": map[string]any{"announcements": h.config.Web.Announcements}})
}
