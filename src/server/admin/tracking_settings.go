package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/tracking"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/retry"
)

type trackingSettingsData struct {
	Tracking config.Tracking
	Types    []string
	Preview  string
	Notice   string
	Error    string
}

func (h *Handler) trackingSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	notice := ""
	if r.URL.Query().Get("saved") == "1" {
		notice = h.translate(w, r, "admin_tracking.saved")
	}
	h.renderTrackingSettings(w, r, http.StatusOK, h.config.Server.Tracking, notice, "")
}

func (h *Handler) saveTrackingSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderTrackingSettings(w, r, http.StatusBadRequest, h.config.Server.Tracking, "", h.translate(w, r, "admin_tracking.form_error"))
		return
	}
	candidate := config.Tracking{
		Type: strings.TrimSpace(r.PostFormValue("analytics.provider")),
		ID:   strings.TrimSpace(r.PostFormValue("id")),
		URL:  strings.TrimSpace(r.PostFormValue("url")),
	}
	if r.PostFormValue("action") == "show" {
		h.renderTrackingSettings(w, r, http.StatusOK, candidate, "", "")
		return
	}
	candidate, err := config.ValidateTracking(candidate)
	if err != nil {
		h.renderTrackingSettings(w, r, http.StatusBadRequest, candidate, "", h.translate(w, r, "admin_tracking.invalid"))
		return
	}
	previous := h.config.Server.Tracking
	h.config.Server.Tracking = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.Tracking = previous
		h.renderTrackingSettings(w, r, http.StatusInternalServerError, previous, "", h.translate(w, r, "admin_tracking.save_error"))
		return
	}
	if h.audit != nil {
		h.audit("admin.tracking.updated", admin.Username, map[string]any{"type": candidate.Type}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/tracking?saved=1")
}

func (h *Handler) testTrackingConnection(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderTrackingSettings(w, r, http.StatusBadRequest, h.config.Server.Tracking, "", h.translate(w, r, "admin_tracking.form_error"))
		return
	}
	candidate := config.Tracking{Type: r.PostFormValue("analytics.provider"), ID: r.PostFormValue("id"), URL: strings.TrimSpace(r.PostFormValue("url"))}
	validated, err := config.ValidateTracking(candidate)
	if err != nil {
		h.renderTrackingSettings(w, r, http.StatusBadRequest, candidate, "", h.translate(w, r, "admin_tracking.invalid"))
		return
	}
	candidate = validated
	if candidate.URL == "" {
		h.renderTrackingSettings(w, r, http.StatusBadRequest, candidate, "", h.translate(w, r, "admin_tracking.test_url_required"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, candidate.URL, nil)
	if err != nil {
		h.renderTrackingSettings(w, r, http.StatusBadRequest, candidate, "", h.translate(w, r, "admin_tracking.request_error"))
		return
	}
	response, err := doTrackingConnection(ctx, &http.Client{Timeout: 5 * time.Second}, req)
	if err != nil {
		h.renderTrackingSettings(w, r, http.StatusOK, candidate, "", h.translate(w, r, "admin_tracking.connection_failed")+" "+err.Error())
		return
	}
	_ = response.Body.Close()
	if response.StatusCode >= http.StatusInternalServerError {
		h.renderTrackingSettings(w, r, http.StatusOK, candidate, "", fmt.Sprintf(h.translate(w, r, "admin_tracking.http_error"), response.StatusCode))
		return
	}
	h.renderTrackingSettings(w, r, http.StatusOK, candidate, h.translate(w, r, "admin_tracking.connection_succeeded"), "")
}

func doTrackingConnection(ctx context.Context, client *http.Client, request *http.Request) (*http.Response, error) {
	return retry.DoHTTP(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return request.Clone(ctx), nil
	})
}

func (h *Handler) renderTrackingSettings(w http.ResponseWriter, r *http.Request, status int, value config.Tracking, notice, errorText string) {
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	preview := h.translate(w, r, "admin_tracking.disabled")
	if snippet, enabled := tracking.Build(value); enabled {
		preview = string(snippet.Tags)
		if snippet.Body != "" {
			preview += "\n" + h.translate(w, r, "admin_tracking.script_endpoint")
		}
	}
	page := h.page(w, r, h.translate(w, r, "admin_tracking.title"), trackingSettingsData{Tracking: value, Types: []string{"google", "matomo", "piwik", "owa", "fathom", "plausible", "umami", "simple", "cloudflare"}, Preview: preview})
	page.Notice = notice
	page.Error = errorText
	if err := h.templates.Render(w, status, "admintracking", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
