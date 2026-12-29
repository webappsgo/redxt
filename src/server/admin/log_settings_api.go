package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/logging"
)

type logSettingsView struct {
	Log          map[string]any      `json:"log"`
	AllowedTypes map[string][]string `json:"allowed_types"`
}

func (h *Handler) apiLogSettings(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, h.logSettingsView())
	case http.MethodPatch:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var body map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
		if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		old := h.config.Logs
		changed, err := h.updateLogSettings(body)
		if err != nil {
			_ = apierror.SendError(w, apierror.Newf(apierror.CodeValidationFailed, "Validation failed: %s", err.Error()))
			return
		}
		if err := h.config.Save(); err != nil {
			h.config.Logs = old
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.logSettingsChanged != nil {
			if err := h.logSettingsChanged(); err != nil {
				h.config.Logs = old
				_ = h.config.Save()
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": changed}, true)
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, h.logSettingsView())
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) logSettingsView() logSettingsView {
	logs := h.config.Logs
	protocol := make(map[string]any, len(logs.Protocol))
	allowedTypes := map[string][]string{
		"access": {"apache", "apache_common", "nginx", "json", "custom"},
		"server": {"text", "json"}, "error": {"text", "json"},
		"audit": {"json"}, "security": {"fail2ban", "syslog", "cef", "json", "text"},
		"debug": {"text", "json"},
	}
	for serviceID, streams := range logs.Protocol {
		service := make(map[string]any, len(streams))
		for logID, file := range streams {
			service[logID] = map[string]any{"file": file.Filename, "type": file.Format}
			allowedTypes["protocol."+serviceID+"."+logID] = config.ProtocolLogFormats(serviceID, logID)
		}
		protocol[serviceID] = service
	}
	base := filepath.Join(filepath.Dir(h.config.Path()), "ssl")
	pathName := func(name string) string {
		if name == "" {
			return ""
		}
		return filepath.Join(base, filepath.Base(name))
	}
	return logSettingsView{
		Log: map[string]any{
			"access":   map[string]any{"type": logs.Access.Format, "custom": logs.Access.Custom},
			"custom":   logs.Custom,
			"server":   map[string]any{"type": logs.Server.Format},
			"error":    map[string]any{"type": logs.Error.Format},
			"audit":    map[string]any{"type": logs.Audit.Format},
			"security": map[string]any{"type": logs.Security.Format},
			"debug":    map[string]any{"type": logs.Debug.Format},
			"protocol": protocol,
			"compress": logs.Compress,
			"syslog": map[string]any{
				"enabled": logs.Syslog.Enabled, "forward_debug": logs.Syslog.ForwardDebug,
				"address": logs.Syslog.Address, "transport": logs.Syslog.Transport,
				"app_name": logs.Syslog.AppName, "facility": logs.Syslog.Facility,
				"tls_verify_peer":      logs.Syslog.TLSVerifyPeer,
				"tls_ca_file":          pathName(logs.Syslog.TLSCAFile),
				"tls_client_cert_file": pathName(logs.Syslog.TLSClientCert),
				"tls_client_key_file":  pathName(logs.Syslog.TLSClientKey),
			},
		},
		AllowedTypes: allowedTypes,
	}
}

func (h *Handler) updateLogSettings(body map[string]json.RawMessage) ([]string, error) {
	if len(body) != 1 || body["log"] == nil {
		return nil, fmt.Errorf("log")
	}
	var changes map[string]json.RawMessage
	if err := json.Unmarshal(body["log"], &changes); err != nil || changes == nil {
		return nil, fmt.Errorf("log")
	}
	old := h.config.Logs
	candidate := old
	candidate.Protocol = make(map[string]map[string]config.ProtocolLogFile, len(old.Protocol))
	for serviceID, streams := range old.Protocol {
		candidate.Protocol[serviceID] = make(map[string]config.ProtocolLogFile, len(streams))
		for logID, file := range streams {
			candidate.Protocol[serviceID][logID] = file
		}
	}
	changed := make([]string, 0, len(changes))
	allowed := h.logSettingsView().AllowedTypes
	for key, raw := range changes {
		if key == "custom" {
			var value string
			if json.Unmarshal(raw, &value) != nil || len(value) > 4096 {
				return nil, fmt.Errorf("log.custom")
			}
			if value != "" && logging.ValidateCustomFormat(value) != nil {
				return nil, fmt.Errorf("log.custom")
			}
			candidate.Custom = value
			changed = append(changed, "log.custom")
			continue
		}
		if key == "compress" {
			if json.Unmarshal(raw, &candidate.Compress) != nil {
				return nil, fmt.Errorf("log.compress")
			}
			changed = append(changed, "log.compress")
			continue
		}
		if key == "syslog" {
			if err := patchSyslogSettings(&candidate.Syslog, raw, &changed); err != nil {
				return nil, err
			}
			continue
		}
		if key == "protocol" {
			if err := patchProtocolLogSettings(&candidate, raw, &changed); err != nil {
				return nil, err
			}
			continue
		}
		if key != "access" && key != "server" && key != "error" && key != "audit" && key != "security" && key != "debug" {
			return nil, fmt.Errorf("log.%s", key)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil || len(fields) == 0 {
			return nil, fmt.Errorf("log.%s", key)
		}
		for field, value := range fields {
			if field == "custom" && key == "access" {
				var format string
				if json.Unmarshal(value, &format) != nil || len(format) > 4096 {
					return nil, fmt.Errorf("log.access.custom")
				}
				if format != "" && logging.ValidateCustomFormat(format) != nil {
					return nil, fmt.Errorf("log.access.custom")
				}
				candidate.Access.Custom = format
				changed = append(changed, "log.access.custom")
				continue
			}
			if field != "type" {
				return nil, fmt.Errorf("log.%s.%s", key, field)
			}
			var format string
			if json.Unmarshal(value, &format) != nil || !containsString(allowed[key], format) {
				return nil, fmt.Errorf("log.%s.type", key)
			}
			switch key {
			case "access":
				candidate.Access.Format = format
			case "server":
				candidate.Server.Format = format
			case "error":
				candidate.Error.Format = format
			case "audit":
				candidate.Audit.Format = format
			case "security":
				candidate.Security.Format = format
			case "debug":
				candidate.Debug.Format = format
			}
			changed = append(changed, "log."+key+".type")
		}
	}
	if candidate.Syslog.Enabled && !validSyslogAddress(candidate.Syslog.Address, candidate.Syslog.Transport) {
		return nil, fmt.Errorf("log.syslog.address")
	}
	if candidate.Access.Format == "custom" && strings.TrimSpace(candidate.Access.Custom) == "" && strings.TrimSpace(candidate.Custom) == "" {
		return nil, fmt.Errorf("log.access.custom")
	}
	candidate, err := config.ValidateLogSettings(candidate)
	if err != nil {
		return nil, err
	}
	h.config.Logs = candidate
	sort.Strings(changed)
	return uniqueStrings(changed), nil
}

func patchProtocolLogSettings(candidate *config.Logs, raw json.RawMessage, changed *[]string) error {
	var services map[string]json.RawMessage
	if err := json.Unmarshal(raw, &services); err != nil || services == nil {
		return errors.New("log.protocol")
	}
	for serviceID, serviceRaw := range services {
		streams, exists := candidate.Protocol[serviceID]
		if !exists {
			return fmt.Errorf("log.protocol.%s", serviceID)
		}
		var updates map[string]json.RawMessage
		if err := json.Unmarshal(serviceRaw, &updates); err != nil || updates == nil {
			return fmt.Errorf("log.protocol.%s", serviceID)
		}
		for logID, updateRaw := range updates {
			file, exists := streams[logID]
			if !exists {
				return fmt.Errorf("log.protocol.%s.%s", serviceID, logID)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(updateRaw, &fields); err != nil || fields == nil || len(fields) == 0 {
				return fmt.Errorf("log.protocol.%s.%s", serviceID, logID)
			}
			for field, value := range fields {
				name := "log.protocol." + serviceID + "." + logID + "." + field
				switch field {
				case "file":
					var filename string
					if json.Unmarshal(value, &filename) != nil || len(filename) > 255 {
						return errors.New(name)
					}
					file.Filename = filename
				case "type":
					var format string
					if json.Unmarshal(value, &format) != nil || !containsString(config.ProtocolLogFormats(serviceID, logID), format) {
						return errors.New(name)
					}
					file.Format = format
				default:
					return errors.New(name)
				}
				*changed = append(*changed, name)
			}
			streams[logID] = file
		}
	}
	return nil
}

func patchSyslogSettings(target *config.SyslogLog, raw json.RawMessage, changed *[]string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return fmt.Errorf("log.syslog")
	}
	for key, value := range fields {
		name := "log.syslog." + key
		switch key {
		case "enabled":
			if json.Unmarshal(value, &target.Enabled) != nil {
				return errors.New(name)
			}
		case "forward_debug":
			if json.Unmarshal(value, &target.ForwardDebug) != nil {
				return errors.New(name)
			}
		case "tls_verify_peer":
			if json.Unmarshal(value, &target.TLSVerifyPeer) != nil {
				return errors.New(name)
			}
		case "address", "transport", "app_name", "facility", "tls_ca_file", "tls_client_cert_file", "tls_client_key_file":
			var text string
			if json.Unmarshal(value, &text) != nil || len(text) > 1024 {
				return errors.New(name)
			}
			switch key {
			case "address":
				target.Address = text
			case "transport":
				target.Transport = text
			case "app_name":
				target.AppName = text
			case "facility":
				target.Facility = text
			case "tls_ca_file":
				target.TLSCAFile = text
			case "tls_client_cert_file":
				target.TLSClientCert = text
			case "tls_client_key_file":
				target.TLSClientKey = text
			}
		default:
			return errors.New(name)
		}
		*changed = append(*changed, name)
	}
	return nil
}

func validSyslogAddress(address, transport string) bool {
	if strings.HasPrefix(address, "/") {
		return filepath.IsAbs(address) && (transport == "udp" || transport == "tcp" || transport == "tls")
	}
	if address == "" || strings.ContainsAny(address, " \t\r\n") {
		return false
	}
	if _, _, err := net.SplitHostPort(address); err == nil {
		return true
	}
	return strings.Contains(address, ".") || strings.Contains(address, ":")
}
