package admin

import (
	"errors"
	"net/http"

	"github.com/webappsgo/redxt/src/overlay"
)

type i2pPageData struct {
	Status     overlay.I2PStatus
	Enabled    bool
	Binary     string
	SAMAddress string
}

func (h *Handler) i2pPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.renderI2PPage(w, r, http.StatusOK, "")
}

func (h *Handler) renderI2PPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	cfg := h.config.Server.I2P
	data := i2pPageData{
		Status:  overlay.I2PStatus{State: "no_provider"},
		Enabled: cfg.Enabled, Binary: cfg.Binary, SAMAddress: cfg.SAMAddress,
	}
	if !cfg.Enabled {
		data.Status.State = "disabled"
	} else if manager := currentI2PManager(h); manager != nil {
		data.Status = manager.Status()
	}
	page := h.page(w, r, h.translate(w, r, "admin_i2p.title"), data)
	if status >= http.StatusBadRequest {
		page.Error = message
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_i2p.saved")
	} else if r.URL.Query().Get("validated") == "1" {
		page.Notice = h.translate(w, r, "admin_i2p.validated")
	} else if r.URL.Query().Get("regenerated") == "1" {
		page.Notice = h.translate(w, r, "admin_i2p.regenerated")
	} else if r.URL.Query().Get("restarted") == "1" {
		page.Notice = h.translate(w, r, "admin_i2p.restarted")
	}
	if err := h.templates.Render(w, status, "admini2p", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveI2PPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderI2PPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_i2p.action_error"))
		return
	}
	enabled, err := i2pBooleanForm(r, "enabled")
	if err != nil {
		h.renderI2PPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_i2p.boolean_error"))
		return
	}
	previous := h.config.Server.I2P
	updated := previous
	if err := applyI2PSettings(&updated, i2pSettingsUpdate{
		Enabled: &enabled, Binary: i2pStringPointer(r.Form.Get("binary")), SAMAddress: i2pStringPointer(r.Form.Get("sam_address")),
	}); err != nil {
		h.renderI2PPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_i2p.action_error"))
		return
	}
	h.config.Server.I2P = updated
	if err := h.config.Save(); err != nil {
		h.config.Server.I2P = previous
		h.renderI2PPage(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_i2p.save_error"))
		return
	}
	if err := h.applyI2PConfig(updated); err != nil {
		h.config.Server.I2P = previous
		if persistErr := h.config.Save(); persistErr != nil {
			h.renderI2PPage(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_i2p.save_error"))
			return
		}
		_ = h.applyI2PConfig(previous)
		h.renderI2PPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_i2p.restart_error"))
		return
	}
	if h.audit != nil {
		h.audit("i2p.configuration_updated", admin.Username, map[string]any{"settings": i2pSettings(&updated)}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/i2p?saved=1")
}

func (h *Handler) validateI2PPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderI2PPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_i2p.action_error"))
		return
	}
	enabled, err := i2pBooleanForm(r, "enabled")
	if err != nil {
		h.renderI2PPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_i2p.boolean_error"))
		return
	}
	updated := h.config.Server.I2P
	if err := applyI2PSettings(&updated, i2pSettingsUpdate{
		Enabled: &enabled, Binary: i2pStringPointer(r.Form.Get("binary")), SAMAddress: i2pStringPointer(r.Form.Get("sam_address")),
	}); err != nil {
		h.renderI2PPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_i2p.action_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/i2p?validated=1")
}

func (h *Handler) restartI2PPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if !h.config.Server.I2P.Enabled {
		h.renderI2PPage(w, r, http.StatusConflict, h.translate(w, r, "admin_i2p.unavailable"))
		return
	}
	if err := h.applyI2PConfig(h.config.Server.I2P); err != nil {
		h.renderI2PPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_i2p.restart_error"))
		return
	}
	if h.audit != nil {
		h.audit("i2p.restarted", admin.Username, nil, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/i2p?restarted=1")
}

func (h *Handler) regenerateI2PPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil || r.Form.Get("confirm") != "1" {
		h.renderI2PPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_i2p.action_error"))
		return
	}
	if h.i2pRegenerate == nil {
		manager := currentI2PManager(h)
		if manager == nil {
			h.renderI2PPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_i2p.unavailable"))
			return
		}
		if _, err := manager.RegenerateAddress(); err != nil {
			h.renderI2PPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_i2p.action_error"))
			return
		}
	} else if err := h.i2pRegenerate(); err != nil {
		h.renderI2PPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_i2p.action_error"))
		return
	}
	if h.audit != nil {
		h.audit("i2p.address_regenerated", admin.Username, nil, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/i2p?regenerated=1")
}

func i2pBooleanForm(r *http.Request, name string) (bool, error) {
	value := r.Form.Get(name)
	if value == "" || value == "false" {
		return false, nil
	}
	if value == "true" {
		return true, nil
	}
	return false, errors.New("invalid boolean")
}

func i2pStringPointer(value string) *string { return &value }
