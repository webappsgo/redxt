package admin

import (
	"net/http"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type apiClusterNodeView struct {
	ID            string `json:"id"`
	DisplayName   string `json:"display_name"`
	PublicURL     string `json:"public_url"`
	Hostname      string `json:"hostname"`
	Version       string `json:"version"`
	CommitHash    string `json:"commit_hash"`
	Status        string `json:"status"`
	LastHeartbeat string `json:"last_heartbeat"`
	JoinedAt      string `json:"joined_at"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

func (h *Handler) apiClusterNodes(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	if h.svc.serverDB == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeClusterNotReady)
		return
	}
	nodes, err := database.ListNodes(r.Context(), h.svc.serverDB)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	now := time.Now().UTC()
	views := make([]apiClusterNodeView, 0, len(nodes))
	for _, node := range nodes {
		views = append(views, apiClusterNodeView{
			ID: node.ID, DisplayName: node.DisplayName, PublicURL: node.PublicURL,
			Hostname: node.Hostname, Version: node.AppVersion, CommitHash: node.CommitHash,
			Status: node.EffectiveState(now), LastHeartbeat: node.LastSeen.UTC().Format(time.RFC3339),
			JoinedAt: node.JoinedAt.UTC().Format(time.RFC3339), UptimeSeconds: node.UptimeSeconds,
		})
	}
	_ = apierror.SendOK(w, map[string]any{"nodes": views})
}
