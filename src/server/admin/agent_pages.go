package admin

import (
	"net/http"
	"os"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
)

type adminAgentTimeView struct {
	Display string
	RFC3339 string
}

type adminAgentListItem struct {
	Agent     Agent
	Connected adminAgentTimeView
	LastSeen  adminAgentTimeView
}

type adminAgentListPageData struct {
	Agents             []adminAgentListItem
	SigningKeyActions  bool
	PasskeyReauth      bool
	Result             string
	RotationKID        string
	PreviousSigningKID string
	QueuedInstructions int
}

type adminAgentMetricPageData struct {
	Record     AgentMetricRecord
	RecordedAt adminAgentTimeView
	CPU        string
	Memory     string
	Disk       string
	NetworkRX  string
	NetworkTX  string
	Load       string
}

type adminAgentDetailPageData struct {
	Agent               Agent
	ServerPublic        []string
	PublicEgressDiffers bool
	Metrics             []adminAgentMetricPageData
	Connected           adminAgentTimeView
	LastSeen            adminAgentTimeView
	Uptime              string
	Token               string
	Command             string
	PowerShellCommand   string
}

func (h *Handler) adminAgentListData(w http.ResponseWriter, r *http.Request, admin Admin, agents []Agent) adminAgentListPageData {
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	data := adminAgentListPageData{Agents: make([]adminAgentListItem, 0, len(agents))}
	for _, agent := range agents {
		data.Agents = append(data.Agents, adminAgentListItem{
			Agent: agent, Connected: formatAdminAgentTime(agent.ConnectedAt, lang, zone, dateFormat, timeFormat),
			LastSeen: formatAdminAgentTime(agent.LastSeenAt, lang, zone, dateFormat, timeFormat),
		})
	}
	return data
}

func (h *Handler) adminAgentDetailData(w http.ResponseWriter, r *http.Request, admin Admin, agent Agent, metrics []AgentMetricRecord, token, command, powershell string) adminAgentDetailPageData {
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	var serverIPv4, serverIPv6 string
	if h.publicURLs != nil {
		serverIPv4, serverIPv6 = h.publicURLs.PublicIPs()
	}
	data := adminAgentDetailPageData{
		Agent:               agent,
		ServerPublic:        publicAddressList(serverIPv4, serverIPv6),
		PublicEgressDiffers: AgentPublicEgressDiffers(serverIPv4, serverIPv6, agent.PublicAddresses),
		Connected:           formatAdminAgentTime(agent.ConnectedAt, lang, zone, dateFormat, timeFormat),
		LastSeen:            formatAdminAgentTime(agent.LastSeenAt, lang, zone, dateFormat, timeFormat),
		Uptime:              commonformat.DurationSecondsInLanguage(agent.UptimeSeconds, lang),
		Token:               token, Command: command, PowerShellCommand: powershell,
		Metrics: make([]adminAgentMetricPageData, 0, len(metrics)),
	}
	for _, metric := range metrics {
		data.Metrics = append(data.Metrics, adminAgentMetricPageData{
			Record: metric, RecordedAt: formatAdminAgentTime(metric.RecordedAt, lang, zone, dateFormat, timeFormat),
			CPU: formatAgentPercent(metric.CPUPercent, lang), Memory: formatAgentPercent(metric.MemoryPercent, lang),
			Disk: formatAgentPercent(metric.DiskPercent, lang), NetworkRX: formatAgentBytes(metric.NetworkRXBytes, lang),
			NetworkTX: formatAgentBytes(metric.NetworkTXBytes, lang),
			Load:      formatAgentLoad(lang, metric.Load1, metric.Load5, metric.Load15),
		})
	}
	return data
}

func publicAddressList(ipv4, ipv6 string) []string {
	addresses := make([]string, 0, 2)
	if ipv4 != "" {
		addresses = append(addresses, ipv4)
	}
	if ipv6 != "" {
		addresses = append(addresses, ipv6)
	}
	return addresses
}

func formatAgentPercent(value *float64, lang string) string {
	if value == nil {
		return "—"
	}
	return commonformat.NumberInLanguage(*value, lang) + "%"
}

func formatAgentBytes(value *int64, lang string) string {
	if value == nil {
		return "—"
	}
	return commonformat.SizeInLanguage(*value, lang)
}

func formatAgentLoad(lang string, values ...*float64) string {
	formatted := make([]string, 0, len(values))
	for _, value := range values {
		if value == nil {
			formatted = append(formatted, "—")
			continue
		}
		formatted = append(formatted, commonformat.NumberInLanguage(*value, lang))
	}
	return strings.Join(formatted, " / ")
}

func (h *Handler) adminDisplaySettings(w http.ResponseWriter, r *http.Request, adminID int64) (string, *time.Location, string, string) {
	lang := requestLanguage(h.config, w, r)
	dateFormat, timeFormat := "auto", "auto"
	if prefs, err := h.svc.Preferences(r.Context(), adminID); err == nil {
		if prefs.DateFormat != "" {
			dateFormat = prefs.DateFormat
		}
		if prefs.TimeFormat != "" {
			timeFormat = prefs.TimeFormat
		}
	}
	zone := time.UTC
	if !h.isTorRequest(r) {
		name := strings.TrimSpace(os.Getenv("TZ"))
		if name == "" {
			name = "America/New_York"
		}
		if location, err := time.LoadLocation(name); err == nil {
			zone = location
		}
	}
	return lang, zone, dateFormat, timeFormat
}

func (h *Handler) isTorRequest(r *http.Request) bool {
	if h.publicURLs != nil {
		_, fqdn, _ := h.publicURLs.URLVars(r)
		if strings.HasSuffix(strings.ToLower(fqdn), ".onion") {
			return true
		}
	}
	return strings.HasSuffix(strings.ToLower(r.Host), ".onion")
}

func formatAdminAgentTime(value time.Time, lang string, zone *time.Location, dateFormat, timeFormat string) adminAgentTimeView {
	if value.IsZero() {
		return adminAgentTimeView{}
	}
	return adminAgentTimeView{
		Display: commonformat.FormatTimeWithPreferences(value, lang, zone, dateFormat, timeFormat),
		RFC3339: value.UTC().Format(time.RFC3339),
	}
}
