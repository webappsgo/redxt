package admin

import (
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/database"
)

type clusterNodeSettingsPageData struct {
	ID, DisplayName, PublicURL string
	IDLocked                   bool
	ErrorKey                   string
}

func (h *Handler) clusterNodeSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := h.clusterNodeSettingsPageData(r)
	title := h.translate(w, r, "admin_cluster_node_settings.title")
	page := h.page(w, r, title, data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminclusternodesettings", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) clusterNodeSettingsPageData(r *http.Request) clusterNodeSettingsPageData {
	id, _ := h.currentClusterNodeID(r.Context())
	displayName := strings.TrimSpace(h.config.Server.Cluster.DisplayName)
	if displayName == "" {
		displayName = effectiveNodeDisplayName("")
	}
	data := clusterNodeSettingsPageData{
		ID: id, DisplayName: displayName, PublicURL: h.config.Server.Cluster.PublicURL,
		IDLocked: h.config.Server.Cluster.Enabled,
	}
	if !data.IDLocked && h.svc.serverDB != nil && h.svc.serverDB.Driver() == database.DriverPostgres {
		joined, err := database.ClusterNodeIDExists(r.Context(), h.svc.serverDB, id)
		data.IDLocked = err != nil || joined
	}
	return data
}

func (h *Handler) saveClusterNodeSettingsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderClusterNodeSettingsError(w, r, http.StatusBadRequest, "admin_cluster_node_settings.errors.invalid_form")
		return
	}
	previous := h.config.Server.Cluster
	candidate := previous
	candidate.DisplayName = strings.TrimSpace(r.PostFormValue("display_name"))
	candidate.PublicURL = strings.TrimSpace(r.PostFormValue("public_url"))
	if candidate.DisplayName == "" || len([]rune(candidate.DisplayName)) > 80 {
		h.renderClusterNodeSettingsError(w, r, http.StatusBadRequest, "admin_cluster_node_settings.errors.display_name_length")
		return
	}
	if candidate.PublicURL != "" {
		if err := h.validateClusterPublicURL(r.Context(), candidate.PublicURL); err != nil {
			h.renderClusterNodeSettingsError(w, r, http.StatusBadRequest, "admin_cluster_node_settings.errors.public_url_invalid")
			return
		}
	}
	currentID, err := h.currentClusterNodeID(r.Context())
	if err != nil {
		h.renderClusterNodeSettingsError(w, r, http.StatusInternalServerError, "admin_cluster_node_settings.errors.identity_read_failed")
		return
	}
	joined := candidate.Enabled
	if !joined && h.svc.serverDB != nil && h.svc.serverDB.Driver() == database.DriverPostgres {
		joined, err = database.ClusterNodeIDExists(r.Context(), h.svc.serverDB, currentID)
		if err != nil {
			h.renderClusterNodeSettingsError(w, r, http.StatusInternalServerError, "admin_cluster_node_settings.errors.membership_check_failed")
			return
		}
	}
	if submittedID := strings.TrimSpace(r.PostFormValue("node_id")); submittedID != "" && submittedID != currentID {
		if joined || !validClusterNodeID(submittedID) {
			h.renderClusterNodeSettingsError(w, r, http.StatusBadRequest, "admin_cluster_node_settings.errors.node_id_locked_or_invalid")
			return
		}
		if h.svc.serverDB != nil && h.svc.serverDB.Driver() == database.DriverPostgres {
			exists, err := database.ClusterNodeIDExists(r.Context(), h.svc.serverDB, submittedID)
			if err != nil {
				h.renderClusterNodeSettingsError(w, r, http.StatusInternalServerError, "admin_cluster_node_settings.errors.node_id_check_failed")
				return
			}
			if exists {
				h.renderClusterNodeSettingsError(w, r, http.StatusConflict, "admin_cluster_node_settings.errors.node_id_in_use")
				return
			}
		}
		candidate.NodeID = submittedID
	}
	h.config.Server.Cluster = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.Cluster = previous
		h.renderClusterNodeSettingsError(w, r, http.StatusInternalServerError, "admin_cluster_node_settings.errors.save_failed")
		return
	}
	if h.svc.serverDB != nil {
		if err := database.UpdateClusterNodeIdentity(r.Context(), h.svc.serverDB, currentID, candidate.DisplayName, candidate.PublicURL); err != nil {
			h.config.Server.Cluster = previous
			_ = h.config.Save()
			h.renderClusterNodeSettingsError(w, r, http.StatusInternalServerError, "admin_cluster_node_settings.errors.registry_update_failed")
			return
		}
	}
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": []string{
			"server.cluster.node_id", "server.cluster.display_name", "server.cluster.public_url",
		}}, true)
	}
	http.Redirect(w, r, h.config.AdminBasePath()+"/nodes/settings?saved=1", http.StatusSeeOther)
}

func (h *Handler) renderClusterNodeSettingsError(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := h.clusterNodeSettingsPageData(r)
	data.ErrorKey = message
	title := h.translate(w, r, "admin_cluster_node_settings.title")
	page := h.page(w, r, title, data)
	if err := h.templates.Render(w, status, "adminclusternodesettings", page); err != nil {
		http.Error(w, h.translate(w, r, message), status)
	}
}
