package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/security"
)

type logTestRequest struct {
	Kind   string `json:"kind"`
	Type   string `json:"type"`
	Custom string `json:"custom"`
}

type logTestResult struct {
	Kind string `json:"kind"`
	Type string `json:"type"`
	Line string `json:"line"`
}

type logSettingsPageData struct {
	Log          map[string]any
	AllowedTypes map[string][]string
	TestOptions  []logTestOption
	TestResult   *logTestResult
	Notice       string
	Error        string
}

type logTestOption struct {
	Kind  string
	Label string
	Types []string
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
	result, err := renderLogSample(body)
	if err != nil {
		_ = apierror.SendError(w, apierror.Newf(apierror.CodeValidationFailed, "Validation failed: %s", err.Error()))
		return
	}
	_ = apierror.SendOK(w, result)
}

func renderLogSample(input logTestRequest) (logTestResult, error) {
	allowed := map[string][]string{
		"access": {"apache", "apache_common", "nginx", "json", "custom"},
		"server": {"text", "json"}, "error": {"text", "json"},
		"audit": {"json"}, "security": {"fail2ban", "syslog", "cef", "json", "text"},
		"debug": {"text", "json"},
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
	body := map[string]any{}
	logFields := map[string]any{}
	for key, values := range r.PostForm {
		if key == "csrf_token" {
			continue
		}
		value := values[len(values)-1]
		if strings.HasPrefix(key, "log.syslog.") {
			fields, _ := logFields["syslog"].(map[string]any)
			if fields == nil {
				fields = map[string]any{}
			}
			field := strings.TrimPrefix(key, "log.syslog.")
			if field == "enabled" || field == "forward_debug" || field == "tls_verify_peer" {
				fields[field] = value == "1"
			} else {
				fields[field] = value
			}
			logFields["syslog"] = fields
		} else if key == "log.compress" {
			logFields["compress"] = value == "1"
		} else if strings.HasPrefix(key, "log.") {
			parts := strings.Split(strings.TrimPrefix(key, "log."), ".")
			if len(parts) == 1 {
				logFields[parts[0]] = value
			} else if len(parts) == 2 {
				fields, _ := logFields[parts[0]].(map[string]any)
				if fields == nil {
					fields = map[string]any{}
				}
				fields[parts[1]] = value
				logFields[parts[0]] = fields
			}
		}
	}
	body["log"] = logFields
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
	if h.logSettingsChanged != nil {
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
	result, err := renderLogSample(logTestRequest{Kind: r.Form.Get("kind"), Type: r.Form.Get("type"), Custom: r.Form.Get("custom")})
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
	options := make([]logTestOption, 0, len(view.AllowedTypes))
	for _, kind := range []string{"access", "server", "error", "audit", "security", "debug"} {
		options = append(options, logTestOption{Kind: kind, Label: h.translate(w, r, "admin_logs."+kind), Types: view.AllowedTypes[kind]})
	}
	return logSettingsPageData{Log: view.Log, AllowedTypes: view.AllowedTypes, TestOptions: options}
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
