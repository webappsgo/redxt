package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/security"
)

type logTestRequest struct {
	Kind      string `json:"kind"`
	ServiceID string `json:"service_id,omitempty"`
	LogID     string `json:"log_id,omitempty"`
	Type      string `json:"type"`
	Custom    string `json:"custom"`
}

type logTestResult struct {
	Kind string `json:"kind"`
	Type string `json:"type"`
	Line string `json:"line"`
}

type logSettingsPageData struct {
	Log             map[string]any
	AllowedTypes    map[string][]string
	TestOptions     []logTestOption
	ProtocolOptions []protocolLogOption
	TestResult      *logTestResult
	Notice          string
	Error           string
}

type logTestOption struct {
	Kind      string
	ServiceID string
	LogID     string
	Label     string
	Types     []string
}

type protocolLogOption struct {
	ServiceID string
	LogID     string
	Label     string
	File      string
	Type      string
	Types     []string
}

type fail2banPageData struct {
	Filter   fail2banFile
	Jail     fail2banFile
	Conflict bool
	Error    string
}

func (h *Handler) testLogFormat(w http.ResponseWriter, r *http.Request) {
	_, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var body logTestRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	result, err := renderConfiguredLogSample(body, h.config.Logs)
	if err != nil {
		_ = apierror.SendError(w, apierror.Newf(apierror.CodeValidationFailed, "Validation failed: %s", err.Error()))
		return
	}
	_ = apierror.SendOK(w, result)
}

func renderLogSample(input logTestRequest) (logTestResult, error) {
	return renderConfiguredLogSample(input, config.DefaultConfig().Logs)
}

func renderConfiguredLogSample(input logTestRequest, logs config.Logs) (logTestResult, error) {
	allowed := map[string][]string{
		"access": {"apache", "apache_common", "nginx", "json", "custom"},
		"server": {"text", "json"}, "error": {"text", "json"},
		"audit": {"ocsf", "cef"}, "security": {"fail2ban", "syslog", "cef", "json", "text"},
		"debug": {"text", "json"},
	}
	if input.Kind == "protocol" {
		if input.ServiceID == "" || input.LogID == "" {
			return logTestResult{}, errors.New("service_id or log_id")
		}
		if _, serviceOK := logs.Protocol[input.ServiceID]; !serviceOK {
			return logTestResult{}, errors.New("service_id")
		}
		if _, streamOK := logs.Protocol[input.ServiceID][input.LogID]; !streamOK {
			return logTestResult{}, errors.New("log_id")
		}
		allowed["protocol"] = config.ProtocolLogFormats(input.ServiceID, input.LogID)
	} else if input.ServiceID != "" || input.LogID != "" {
		return logTestResult{}, errors.New("service_id or log_id")
	}
	formats, ok := allowed[input.Kind]
	if !ok || !containsString(formats, input.Type) {
		return logTestResult{}, errors.New("kind or type")
	}
	if input.Type == "custom" && input.Kind != "access" {
		return logTestResult{}, errors.New("type")
	}
	if input.Type == "custom" {
		if err := logging.ValidateCustomFormat(input.Custom); err != nil {
			return logTestResult{}, errors.New("custom")
		}
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	entry := logging.Entry{Time: now, RemoteIP: "192.0.2.1", Method: "GET", Path: "/", Status: 200, Bytes: 42, Latency: 12 * time.Millisecond, UserAgent: "redxt-test", Referer: "-", RequestID: "sample-request-id", FQDN: "example.test", Protocol: "HTTP/1.1"}
	line := ""
	switch input.Type {
	case "apache":
		line = logging.FormatApache(entry)
	case "apache_common":
		line = logging.FormatApacheCommon(entry)
	case "nginx":
		line = logging.FormatNginx(entry)
	case "custom":
		line = logging.FormatCustom(input.Custom, entry)
	case "fail2ban":
		line = logging.FormatFail2ban(now, "Failed login attempt from 192.0.2.1 for user example")
	case "syslog":
		line = logging.FormatSyslog(now, slog.LevelWarn, "example.test", "redxt", "Policy event from 192.0.2.1")
	case "cef":
		line = logging.FormatCEF("1", "policy", "Policy event", 5, map[string]string{"src": "192.0.2.1"})
	case "text":
		line = logging.FormatText(now, slog.LevelInfo, "Sample "+input.Kind+" event", nil)
	case "json":
		encoded, err := logging.FormatJSON(now, slog.LevelInfo, "Sample "+input.Kind+" event", nil)
		if err != nil {
			return logTestResult{}, err
		}
		line = string(encoded)
	case "ocsf":
		encoded, err := json.Marshal(map[string]any{
			"class_uid": 3004, "class_name": "Entity Management", "category_uid": 3,
			"activity_id": 99, "type_uid": 300499, "time": now.UnixMilli(),
			"time_dt": now.Format(time.RFC3339Nano), "severity_id": 1, "status_id": 1,
			"metadata": map[string]any{"uid": "01JHZQ8M3K5N7P9R2T4V6W8X0Y", "event_code": "sample.event", "version": "1.10.0"},
			"service":  map[string]string{"name": "redxt"},
			"unmapped": map[string]any{"category": "sample", "source": "web", "details": map[string]string{"message": "Sample audit event"}},
		})
		if err != nil {
			return logTestResult{}, err
		}
		line = string(encoded)
	}
	if input.Kind == "protocol" {
		message := "Sample " + input.ServiceID + " " + input.LogID + " event"
		attrs := []slog.Attr{
			slog.String("service", input.ServiceID), slog.String("stream", input.LogID),
			slog.String("peer", "192.0.2.1"),
		}
		if input.Type == "json" {
			encoded, err := logging.FormatJSON(now, slog.LevelInfo, message, attrs)
			if err != nil {
				return logTestResult{}, err
			}
			line = string(encoded)
		} else {
			line = logging.FormatText(now, slog.LevelInfo, message, attrs)
		}
	}
	return logTestResult{Kind: input.Kind, Type: input.Type, Line: line}, nil
}

func (h *Handler) logSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	view := h.logSettingsView()
	data := h.logSettingsPageData(w, r, view)
	if r.URL.Query().Get("result") == "saved" {
		data.Notice = h.translate(w, r, "admin_log_settings.saved")
	}
	h.render(w, r, http.StatusOK, "adminlogsettings", h.translate(w, r, "admin_log_settings.title"), data)
}

func (h *Handler) saveLogSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderLogSettingsError(w, r, http.StatusBadRequest, "admin_log_settings.form_error")
		return
	}
	logFields := map[string]any{}
	for key, values := range r.PostForm {
		if key == "csrf_token" {
			continue
		}
		value := values[len(values)-1]
		if strings.HasPrefix(key, "logging.") {
			parts := strings.Split(strings.TrimPrefix(key, "logging."), ".")
			var target map[string]any = logFields
			for _, part := range parts[:len(parts)-1] {
				next, _ := target[part].(map[string]any)
				if next == nil {
					next = map[string]any{}
					target[part] = next
				}
				target = next
			}
			field := parts[len(parts)-1]
			if field == "compress" || field == "debug" || field == "verify" || field == "mask_usernames" || field == "include_user_agent" {
				target[field] = value == "1"
			} else {
				target[field] = value
			}
		}
	}
	body := map[string]any{"logging": logFields}
	encoded, _ := json.Marshal(body)
	var decoded map[string]json.RawMessage
	_ = json.Unmarshal(encoded, &decoded)
	old := h.config.Logs
	changed, err := h.updateLogSettings(decoded)
	if err != nil {
		h.config.Logs = old
		h.renderLogSettingsError(w, r, http.StatusUnprocessableEntity, "admin_log_settings.validation_error")
		return
	}
	if err := h.config.Save(); err != nil {
		h.config.Logs = old
		h.renderLogSettingsError(w, r, http.StatusInternalServerError, "admin_log_settings.save_error")
		return
	}
	restartRequired := containsString(changed, "logging.audit_log.file") || containsString(changed, "logging.audit_log.group")
	if restartRequired {
		newFile, newGroup := h.config.Logs.Audit.Filename, h.config.Logs.Audit.Group
		h.config.Logs.Audit.Filename, h.config.Logs.Audit.Group = old.Audit.Filename, old.Audit.Group
		if h.logSettingsChanged != nil {
			if err := h.logSettingsChanged(); err != nil {
				h.config.Logs = old
				_ = h.config.Save()
				h.renderLogSettingsError(w, r, http.StatusInternalServerError, "admin_log_settings.save_error")
				return
			}
		}
		h.config.Logs.Audit.Filename, h.config.Logs.Audit.Group = newFile, newGroup
	} else if h.logSettingsChanged != nil {
		if err := h.logSettingsChanged(); err != nil {
			h.config.Logs = old
			_ = h.config.Save()
			h.renderLogSettingsError(w, r, http.StatusInternalServerError, "admin_log_settings.save_error")
			return
		}
	}
	admin, _ := h.currentAdmin(r)
	h.auditAPI(r.Context(), "config.updated", admin.Username, map[string]any{"variables": changed}, true)
	redirect(w, r, h.config.AdminBasePath()+"/logs/settings?result=saved")
}

func (h *Handler) testLogFormatPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderLogSettingsError(w, r, http.StatusBadRequest, "admin_log_settings.form_error")
		return
	}
	result, err := renderConfiguredLogSample(logTestRequest{Kind: r.Form.Get("kind"), ServiceID: r.Form.Get("service_id"), LogID: r.Form.Get("log_id"), Type: r.Form.Get("type"), Custom: r.Form.Get("custom")}, h.config.Logs)
	view := h.logSettingsView()
	data := h.logSettingsPageData(w, r, view)
	if err != nil {
		data.Error = h.translate(w, r, "admin_log_settings.validation_error")
	} else {
		data.TestResult = &result
	}
	h.render(w, r, http.StatusOK, "adminlogsettings", h.translate(w, r, "admin_log_settings.title"), data)
}

func (h *Handler) renderLogSettingsError(w http.ResponseWriter, r *http.Request, status int, key string) {
	view := h.logSettingsView()
	data := h.logSettingsPageData(w, r, view)
	data.Error = h.translate(w, r, key)
	h.render(w, r, status, "adminlogsettings", h.translate(w, r, "admin_log_settings.title"), data)
}

func (h *Handler) logSettingsPageData(w http.ResponseWriter, r *http.Request, view logSettingsView) logSettingsPageData {
	options := make([]logTestOption, 0, len(view.AllowedFormats))
	for _, kind := range []string{"access", "server", "error", "audit", "security", "debug"} {
		types := map[string][]string{
			"access": view.AllowedFormats["access_log"], "server": {"text", "json"}, "error": {"text", "json"},
			"audit": view.AllowedFormats["audit_log"], "security": view.AllowedFormats["security_log"], "debug": {"text", "json"},
		}[kind]
		options = append(options, logTestOption{Kind: kind, Label: h.translate(w, r, "admin_logs."+kind), Types: types})
	}
	protocolOptions := make([]protocolLogOption, 0)
	services := make([]string, 0, len(h.config.Logs.Protocol))
	for serviceID := range h.config.Logs.Protocol {
		services = append(services, serviceID)
	}
	sort.Strings(services)
	for _, serviceID := range services {
		streams := h.config.Logs.Protocol[serviceID]
		logIDs := make([]string, 0, len(streams))
		for logID := range streams {
			logIDs = append(logIDs, logID)
		}
		sort.Strings(logIDs)
		for _, logID := range logIDs {
			file := streams[logID]
			label := h.translate(w, r, "admin_log_settings.protocol."+logID)
			option := protocolLogOption{ServiceID: serviceID, LogID: logID, Label: label, File: file.Filename, Type: file.Format, Types: view.AllowedFormats["protocol."+serviceID+"."+logID]}
			protocolOptions = append(protocolOptions, option)
			options = append(options, logTestOption{Kind: "protocol", Label: label, Types: option.Types, ServiceID: serviceID, LogID: logID})
		}
	}
	return logSettingsPageData{Log: view.Logging, AllowedTypes: view.AllowedFormats, TestOptions: options, ProtocolOptions: protocolOptions}
}

func (h *Handler) fail2banPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := fail2banPageData{Conflict: h.config.Logs.Security.Format != "fail2ban"}
	status := http.StatusOK
	if data.Conflict {
		status = http.StatusConflict
	} else {
		data.Filter, data.Jail = h.fail2banFiles()
	}
	h.render(w, r, status, "adminfail2ban", h.translate(w, r, "admin_fail2ban.title"), data)
}

func (h *Handler) fail2banDownload(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.config.Logs.Security.Format != "fail2ban" {
		http.Error(w, h.translate(w, r, "admin_fail2ban.unavailable"), http.StatusConflict)
		return
	}
	filter, jail := h.fail2banFiles()
	var selected fail2banFile
	switch r.URL.Query().Get("part") {
	case "filter":
		selected = filter
	case "jail":
		selected = jail
	default:
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", selected.File))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(selected.Content))
}
