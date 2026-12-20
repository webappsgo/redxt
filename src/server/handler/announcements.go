package handler

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/server/template"
)

const dismissedAnnouncementsCookie = "dismissed_announcements"

func (h *Handler) activeAnnouncements(r *http.Request, now time.Time) []template.AnnouncementView {
	configured := h.config.Web.Announcements
	if !configured.Enabled {
		return []template.AnnouncementView{}
	}
	dismissed := dismissedAnnouncementIDs(r)
	active := make([]template.AnnouncementView, 0, len(configured.Messages))
	for _, message := range configured.Messages {
		if _, ok := dismissed[message.ID]; ok {
			continue
		}
		start, startErr := time.Parse(time.RFC3339, message.Start)
		end, endErr := time.Parse(time.RFC3339, message.End)
		if startErr != nil || endErr != nil || now.Before(start) || !now.Before(end) {
			continue
		}
		active = append(active, template.AnnouncementView{
			ID: message.ID, Type: message.Type, Title: message.Title,
			Message: message.Message, Dismissible: message.Dismissible,
		})
	}
	return active
}

func dismissedAnnouncementIDs(r *http.Request) map[string]struct{} {
	dismissed := make(map[string]struct{})
	for _, id := range dismissedAnnouncementValues(r) {
		dismissed[id] = struct{}{}
	}
	return dismissed
}

func dismissedAnnouncementValues(r *http.Request) []string {
	if r == nil {
		return nil
	}
	cookie, err := r.Cookie(dismissedAnnouncementsCookie)
	if err != nil || len(cookie.Value) > 4096 {
		return nil
	}
	seen := make(map[string]struct{})
	values := make([]string, 0)
	for _, encoded := range strings.Split(cookie.Value, ",") {
		id, err := url.QueryUnescape(encoded)
		if err != nil {
			return nil
		}
		if id == "" {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		values = append(values, id)
	}
	return values
}

func (h *Handler) webDismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	id := formValue(r, "id")
	dismissible := false
	for _, message := range h.config.Web.Announcements.Messages {
		if message.ID == id && message.Dismissible {
			dismissible = true
			break
		}
	}
	if !dismissible {
		http.NotFound(w, r)
		return
	}
	values := dismissedAnnouncementValues(r)
	seen := make(map[string]struct{}, len(values)+1)
	for _, value := range values {
		seen[value] = struct{}{}
	}
	if _, exists := seen[id]; !exists {
		values = append(values, id)
	}
	encodedValues := make([]string, 0, len(values))
	for _, value := range values {
		encodedValues = append(encodedValues, url.QueryEscape(value))
	}
	encoded := strings.Join(encodedValues, ",")
	http.SetCookie(w, &http.Cookie{
		Name: dismissedAnnouncementsCookie, Value: encoded, Path: "/",
		MaxAge: 365 * 24 * 60 * 60, Secure: h.requestHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
	redirect(w, r, announcementReturnTarget(r))
}

func announcementReturnTarget(r *http.Request) string {
	if r == nil {
		return "/"
	}
	referrer, err := url.Parse(r.Referer())
	if err != nil || !referrer.IsAbs() || !strings.EqualFold(referrer.Host, r.Host) || (referrer.Scheme != "http" && referrer.Scheme != "https") {
		return "/"
	}
	if referrer.RequestURI() == "" || strings.HasPrefix(referrer.RequestURI(), "//") {
		return "/"
	}
	return referrer.RequestURI()
}
