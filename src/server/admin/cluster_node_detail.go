package admin

import (
	"net/http"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type clusterNodeSystemView struct {
	Status           string   `json:"-"`
	CPUPercent       *float64 `json:"cpu_percent"`
	MemoryUsedBytes  *int64   `json:"memory_used_bytes"`
	MemoryTotalBytes *int64   `json:"memory_total_bytes"`
	DiskUsedBytes    *int64   `json:"disk_used_bytes"`
	DiskTotalBytes   *int64   `json:"disk_total_bytes"`
}

type clusterNodeDatabaseView struct {
	Status    string `json:"status"`
	LatencyMS *int64 `json:"latency_ms"`
}

type clusterNodeTorView struct {
	Status        string  `json:"status"`
	SectionStatus string  `json:"-"`
	OnionAddress  *string `json:"onion_address"`
}

type clusterNodeDetailView struct {
	apiClusterNodeView
	PrivateAddress string                  `json:"-"`
	System         clusterNodeSystemView   `json:"system"`
	Database       clusterNodeDatabaseView `json:"database"`
	Tor            clusterNodeTorView      `json:"tor"`
}

func clusterNodeDetail(node database.Node, now time.Time) clusterNodeDetailView {
	base := apiClusterNodeView{
		ID: node.ID, DisplayName: node.DisplayName, PublicURL: node.PublicURL,
		Hostname: node.Hostname, Version: node.AppVersion, CommitHash: node.CommitHash,
		Status: node.EffectiveState(now), LastHeartbeat: node.LastSeen.UTC().Format(time.RFC3339),
		JoinedAt: node.JoinedAt.UTC().Format(time.RFC3339), UptimeSeconds: node.UptimeSeconds,
	}
	fresh := !node.TelemetryAt.IsZero() && now.Sub(node.TelemetryAt) <= database.HeartbeatTimeout && base.Status == database.NodeHealthy
	system := clusterNodeSystemView{Status: "degraded"}
	databaseView := clusterNodeDatabaseView{Status: "degraded"}
	tor := clusterNodeTorView{Status: "unavailable", SectionStatus: "degraded"}
	if fresh {
		system.CPUPercent = node.SystemInfo.CPUPercent
		system.MemoryUsedBytes = node.SystemInfo.MemoryUsedBytes
		system.MemoryTotalBytes = node.SystemInfo.MemoryTotalBytes
		system.DiskUsedBytes = node.SystemInfo.DiskUsedBytes
		system.DiskTotalBytes = node.SystemInfo.DiskTotalBytes
		if system.CPUPercent != nil && system.MemoryUsedBytes != nil && system.MemoryTotalBytes != nil && system.DiskUsedBytes != nil && system.DiskTotalBytes != nil {
			system.Status = "healthy"
		}
		databaseView.Status = node.DatabaseInfo.Status
		databaseView.LatencyMS = node.DatabaseInfo.LatencyMS
		if databaseView.Status == "" {
			databaseView.Status = "unavailable"
		}
		tor.Status = node.TorInfo.Status
		if tor.Status == "" {
			tor.Status = "unavailable"
		}
		tor.OnionAddress = node.TorInfo.OnionAddress
		switch tor.Status {
		case "disabled":
			tor.SectionStatus = "healthy"
		case "enabled":
			if tor.OnionAddress != nil && *tor.OnionAddress != "" {
				tor.SectionStatus = "healthy"
			}
		default:
			tor.Status = "unavailable"
		}
		if databaseView.Status == "healthy" && databaseView.LatencyMS == nil {
			databaseView.Status = "degraded"
		}
	}
	return clusterNodeDetailView{apiClusterNodeView: base, PrivateAddress: node.Address, System: system, Database: databaseView, Tor: tor}
}

func (h *Handler) apiClusterNodeDetail(w http.ResponseWriter, r *http.Request) {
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
	for _, node := range nodes {
		if node.ID == r.PathValue("node") {
			_ = apierror.SendOK(w, clusterNodeDetail(node, time.Now().UTC()))
			return
		}
	}
	_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
}
