package admin

import (
	"math"
	"net/http"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/database"
)

type clusterNodeRow struct {
	ID, Name, Status, StatusKey, Uptime, Version string
	LastSeen                                     adminAgentTimeView
}

type clusterNodesPageData struct {
	ClusterReady bool
	Nodes        []clusterNodeRow
}

type clusterNodeSystemPageData struct {
	Status, CPU, MemoryUsed, MemoryTotal, DiskUsed, DiskTotal string
}

type clusterNodeDatabasePageData struct {
	Status, Latency string
}

type clusterNodeTorPageData struct {
	Status, SectionStatus, OnionAddress string
}

type clusterNodeDetailPageData struct {
	Node                    clusterNodeDetailView
	StatusLabel             string
	Uptime                  string
	LastHeartbeat, JoinedAt adminAgentTimeView
	System                  clusterNodeSystemPageData
	Database                clusterNodeDatabasePageData
	Tor                     clusterNodeTorPageData
}

func (h *Handler) clusterNodesPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := clusterNodesPageData{Nodes: []clusterNodeRow{}}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	if h.svc.serverDB != nil {
		nodes, err := database.ListNodes(r.Context(), h.svc.serverDB)
		if err != nil {
			http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
			return
		}
		data.ClusterReady = true
		now := time.Now().UTC()
		for _, node := range nodes {
			name := node.Hostname
			if name == "" {
				name = node.ID
			}
			statusKey := clusterNodeStatusKey(node.EffectiveState(now))
			data.Nodes = append(data.Nodes, clusterNodeRow{
				ID: node.ID, Name: name, Status: h.translate(w, r, statusKey), StatusKey: statusKey,
				Uptime: formatClusterUptime(node.UptimeSeconds, lang), Version: node.AppVersion,
				LastSeen: formatAdminAgentTime(node.LastSeen, lang, zone, dateFormat, timeFormat),
			})
		}
	}
	title := h.translate(w, r, "admin_cluster_nodes.title")
	page := h.page(w, r, title, data)
	if err := h.templates.Render(w, http.StatusOK, "adminclusternodes", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) clusterNodeDetailPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.templates == nil || h.svc.serverDB == nil {
		http.NotFound(w, r)
		return
	}
	nodes, err := database.ListNodes(r.Context(), h.svc.serverDB)
	if err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	for _, node := range nodes {
		if node.ID != r.PathValue("node") {
			continue
		}
		detail := clusterNodeDetail(node, now)
		name := detail.DisplayName
		if name == "" {
			name = detail.Hostname
		}
		if name == "" {
			name = detail.ID
		}
		title := h.translate(w, r, "admin_cluster_nodes.detail_title") + ": " + name
		page := h.page(w, r, title, clusterNodeDetailPageData{
			Node:          detail,
			StatusLabel:   h.translate(w, r, clusterNodeStatusKey(detail.Status)),
			Uptime:        formatClusterUptime(detail.UptimeSeconds, lang),
			LastHeartbeat: formatAdminAgentTime(node.LastSeen, lang, zone, dateFormat, timeFormat),
			JoinedAt:      formatAdminAgentTime(node.JoinedAt, lang, zone, dateFormat, timeFormat),
			System: clusterNodeSystemPageData{
				Status:      h.translate(w, r, clusterNodeSectionKey(detail.System.Status)),
				CPU:         formatClusterFloat(detail.System.CPUPercent, h.translate(w, r, "admin_cluster_nodes.unavailable"), lang),
				MemoryUsed:  formatClusterSize(detail.System.MemoryUsedBytes, h.translate(w, r, "admin_cluster_nodes.unavailable"), lang),
				MemoryTotal: formatClusterSize(detail.System.MemoryTotalBytes, h.translate(w, r, "admin_cluster_nodes.unavailable"), lang),
				DiskUsed:    formatClusterSize(detail.System.DiskUsedBytes, h.translate(w, r, "admin_cluster_nodes.unavailable"), lang),
				DiskTotal:   formatClusterSize(detail.System.DiskTotalBytes, h.translate(w, r, "admin_cluster_nodes.unavailable"), lang),
			},
			Database: clusterNodeDatabasePageData{
				Status:  h.translate(w, r, clusterNodeDatabaseKey(detail.Database.Status)),
				Latency: formatClusterInt(detail.Database.LatencyMS, h.translate(w, r, "admin_cluster_nodes.unavailable"), lang),
			},
			Tor: clusterNodeTorPageData{
				Status:        h.translate(w, r, clusterNodeTorKey(detail.Tor.Status)),
				SectionStatus: h.translate(w, r, clusterNodeSectionKey(detail.Tor.SectionStatus)),
				OnionAddress:  formatClusterString(detail.Tor.OnionAddress, h.translate(w, r, "admin_cluster_nodes.unavailable")),
			},
		})
		if err := h.templates.Render(w, http.StatusOK, "adminclusternodedetail", page); err != nil {
			http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		}
		return
	}
	http.NotFound(w, r)
}

func formatClusterUptime(seconds int64, lang string) string {
	if seconds < 0 || seconds > int64((1<<63-1)/int64(time.Second)) {
		return "—"
	}
	return commonformat.DurationInLanguage(time.Duration(seconds)*time.Second, lang)
}

func formatClusterFloat(value *float64, fallback, lang string) string {
	if value == nil {
		return fallback
	}
	return commonformat.NumberInLanguage(math.Round(*value*10)/10, lang) + "%"
}

func formatClusterInt(value *int64, fallback, lang string) string {
	if value == nil {
		return fallback
	}
	return commonformat.CountInLanguage(*value, lang)
}

func formatClusterSize(value *int64, fallback, lang string) string {
	if value == nil {
		return fallback
	}
	return commonformat.SizeInLanguage(*value, lang)
}

func formatClusterString(value *string, fallback string) string {
	if value == nil || *value == "" {
		return fallback
	}
	return *value
}

func clusterNodeStatusKey(value string) string {
	switch value {
	case database.NodeHealthy:
		return "admin_cluster_nodes.status_healthy"
	case database.NodeOffline:
		return "admin_cluster_nodes.status_offline"
	default:
		return "admin_cluster_nodes.status_degraded"
	}
}

func clusterNodeSectionKey(value string) string {
	if value == "healthy" {
		return "admin_cluster_nodes.section_healthy"
	}
	return "admin_cluster_nodes.section_degraded"
}

func clusterNodeDatabaseKey(value string) string {
	switch value {
	case "healthy":
		return "admin_cluster_nodes.database_healthy"
	case "degraded":
		return "admin_cluster_nodes.database_degraded"
	default:
		return "admin_cluster_nodes.database_unavailable"
	}
}

func clusterNodeTorKey(value string) string {
	switch value {
	case "enabled":
		return "admin_cluster_nodes.tor_enabled"
	case "disabled":
		return "admin_cluster_nodes.tor_disabled"
	default:
		return "admin_cluster_nodes.tor_unavailable"
	}
}
