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
	Logging         map[string]any      `json:"logging"`
	AllowedFormats  map[string][]string `json:"allowed_formats"`
	RestartRequired bool                `json:"restart_required,omitempty"`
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
		restartRequired := containsString(changed, "logging.audit_log.file") || containsString(changed, "logging.audit_log.group")
		if restartRequired {
			newFile, newGroup := h.config.Logs.Audit.Filename, h.config.Logs.Audit.Group
			h.config.Logs.Audit.Filename, h.config.Logs.Audit.Group = old.Audit.Filename, old.Audit.Group
			if h.logSettingsChanged != nil {
				if err := h.logSettingsChanged(); err != nil {
					h.config.Logs = old
					_ = h.config.Save()
					_ = apierror.SendErrorCode(w, apierror.CodeServerError)
					return
				}
			}
			h.config.Logs.Audit.Filename, h.config.Logs.Audit.Group = newFile, newGroup
		} else if h.logSettingsChanged != nil {
			if err := h.logSettingsChanged(); err != nil {
				h.config.Logs = old
				_ = h.config.Save()
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": changed}, true)
		w.Header().Set("Cache-Control", "no-store")
		view := h.logSettingsView()
		view.RestartRequired = restartRequired
		_ = apierror.SendOK(w, view)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) logSettingsView() logSettingsView {
	logs := h.config.Logs
	protocol := make(map[string]any, len(logs.Protocol))
	allowed := map[string][]string{
		"access_log":   {"apache", "apache_common", "nginx", "json", "custom"},
		"security_log": {"fail2ban", "syslog", "cef", "json", "text"},
		"audit_log":    {"ocsf", "cef"},
	}
	for serviceID, streams := range logs.Protocol {
		service := make(map[string]any, len(streams))
		for logID, file := range streams {
			service[logID] = map[string]any{"file": file.Filename, "format": file.Format}
			allowed["protocol."+serviceID+"."+logID] = config.ProtocolLogFormats(serviceID, logID)
		}
		protocol[serviceID] = service
	}
	base := filepath.Join(filepath.Dir(h.config.Path()), "ssl")
	pathName := func(name string) string {
		if name == "" {
			return ""
		}
		return filepath.Base(filepath.Clean(filepath.Join(base, filepath.Base(name))))
	}
	return logSettingsView{Logging: map[string]any{
		"level": logs.Level, "rotate": logs.Rotate, "retention": logs.Keep, "compress": logs.Compress,
		"access_log":   map[string]any{"file": logs.Access.Filename, "format": logs.Access.Format, "pattern": logs.Access.Custom, "rotate": logs.Access.Rotate},
		"server_log":   map[string]any{"file": logs.Server.Filename},
		"error_log":    map[string]any{"file": logs.Error.Filename},
		"debug_log":    map[string]any{"file": logs.Debug.Filename},
		"security_log": map[string]any{"file": logs.Security.Filename, "format": logs.Security.Format},
		"audit_log":    map[string]any{"file": logs.Audit.Filename, "format": logs.Audit.Format, "rotate": logs.Audit.Rotate, "retention": logs.Audit.Keep, "group": logs.Audit.Group, "mask_usernames": logs.Audit.MaskUsernames, "include_user_agent": logs.Audit.IncludeUserAgent},
		"protocol":     protocol,
		"syslog": map[string]any{
			"address": logs.Syslog.Address, "transport": logs.Syslog.Transport,
			"debug": logs.Syslog.ForwardDebug, "facility": logs.Syslog.Facility,
			"tls": map[string]any{"verify": logs.Syslog.TLSVerifyPeer, "ca": pathName(logs.Syslog.TLSCAFile), "cert": pathName(logs.Syslog.TLSClientCert), "key": pathName(logs.Syslog.TLSClientKey)},
		},
	}, AllowedFormats: allowed}
}

func (h *Handler) updateLogSettings(body map[string]json.RawMessage) ([]string, error) {
	if len(body) != 1 {
		keys := make([]string, 0, len(body))
		for key := range body {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if len(keys) > 0 {
			return nil, errors.New(keys[0])
		}
		return nil, errors.New("logging")
	}
	if body["logging"] == nil {
		for key := range body {
			return nil, errors.New(key)
		}
		return nil, fmt.Errorf("logging")
	}
	var changes map[string]json.RawMessage
	if err := json.Unmarshal(body["logging"], &changes); err != nil || changes == nil {
		return nil, fmt.Errorf("logging")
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
	allowed := h.logSettingsView().AllowedFormats
	for key, raw := range changes {
		name := "logging." + key
		switch key {
		case "level", "rotate", "retention":
			var value string
			if json.Unmarshal(raw, &value) != nil {
				return nil, errors.New(name)
			}
			switch key {
			case "level":
				candidate.Level = value
			case "rotate":
				candidate.Rotate = value
			case "retention":
				candidate.Keep = value
			}
			changed = append(changed, name)
		case "compress":
			if json.Unmarshal(raw, &candidate.Compress) != nil {
				return nil, errors.New(name)
			}
			changed = append(changed, name)
		case "syslog":
			if err := patchSyslogSettings(&candidate.Syslog, raw, &changed); err != nil {
				return nil, err
			}
		case "protocol":
			if err := patchProtocolLogSettings(&candidate, raw, &changed); err != nil {
				return nil, err
			}
		case "access_log", "server_log", "error_log", "debug_log", "security_log", "audit_log":
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil || fields == nil || len(fields) == 0 {
				return nil, errors.New(name)
			}
			for field, value := range fields {
				fieldName := name + "." + field
				if field == "file" {
					var filename string
					if json.Unmarshal(value, &filename) != nil || len(filename) > 255 {
						return nil, errors.New(fieldName)
					}
					switch key {
					case "access_log":
						candidate.Access.Filename = filename
					case "server_log":
						candidate.Server.Filename = filename
					case "error_log":
						candidate.Error.Filename = filename
					case "debug_log":
						candidate.Debug.Filename = filename
					case "security_log":
						candidate.Security.Filename = filename
					case "audit_log":
						candidate.Audit.Filename = filename
					}
					changed = append(changed, fieldName)
					continue
				}
				if field == "format" && (key == "access_log" || key == "security_log" || key == "audit_log") {
					var format string
					if json.Unmarshal(value, &format) != nil || !containsString(allowed[key], format) {
						return nil, errors.New(fieldName)
					}
					switch key {
					case "access_log":
						candidate.Access.Format = format
					case "security_log":
						candidate.Security.Format = format
					case "audit_log":
						candidate.Audit.Format = format
					}
					changed = append(changed, fieldName)
					continue
				}
				if field == "pattern" && key == "access_log" {
					var pattern string
					if json.Unmarshal(value, &pattern) != nil || len(pattern) > 4096 || (pattern != "" && logging.ValidateCustomFormat(pattern) != nil) {
						return nil, errors.New(fieldName)
					}
					candidate.Access.Custom = pattern
					changed = append(changed, fieldName)
					continue
				}
				if field == "rotate" && (key == "access_log" || key == "audit_log") {
					var policy string
					if json.Unmarshal(value, &policy) != nil {
						return nil, errors.New(fieldName)
					}
					if key == "access_log" {
						candidate.Access.Rotate = policy
					} else {
						candidate.Audit.Rotate = policy
					}
					changed = append(changed, fieldName)
					continue
				}
				if field == "retention" && key == "audit_log" {
					var policy string
					if json.Unmarshal(value, &policy) != nil {
						return nil, errors.New(fieldName)
					}
					candidate.Audit.Keep = policy
					changed = append(changed, fieldName)
					continue
				}
				if field == "group" && key == "audit_log" {
					var group string
					if json.Unmarshal(value, &group) != nil || len(group) > 128 {
						return nil, errors.New(fieldName)
					}
					candidate.Audit.Group = group
					changed = append(changed, fieldName)
					continue
				}
				return nil, errors.New(fieldName)
			}
		default:
			return nil, errors.New(name)
		}
	}
	if candidate.Syslog.Address != "" && !validSyslogAddress(candidate.Syslog.Address, candidate.Syslog.Transport) {
		return nil, errors.New("logging.syslog.address")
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
		return errors.New("logging.protocol")
	}
	for serviceID, serviceRaw := range services {
		streams, exists := candidate.Protocol[serviceID]
		if !exists {
			return fmt.Errorf("logging.protocol.%s", serviceID)
		}
		var updates map[string]json.RawMessage
		if err := json.Unmarshal(serviceRaw, &updates); err != nil || updates == nil {
			return fmt.Errorf("logging.protocol.%s", serviceID)
		}
		for logID, updateRaw := range updates {
			file, exists := streams[logID]
			if !exists {
				return fmt.Errorf("logging.protocol.%s.%s", serviceID, logID)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(updateRaw, &fields); err != nil || fields == nil || len(fields) == 0 {
				return fmt.Errorf("logging.protocol.%s.%s", serviceID, logID)
			}
			for field, value := range fields {
				name := "logging.protocol." + serviceID + "." + logID + "." + field
				switch field {
				case "file":
					var filename string
					if json.Unmarshal(value, &filename) != nil || len(filename) > 255 {
						return errors.New(name)
					}
					file.Filename = filename
				case "format":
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
		return errors.New("logging.syslog")
	}
	for key, value := range fields {
		name := "logging.syslog." + key
		if key == "tls" {
			var tlsFields map[string]json.RawMessage
			if err := json.Unmarshal(value, &tlsFields); err != nil || tlsFields == nil {
				return errors.New(name)
			}
			for tlsKey, tlsValue := range tlsFields {
				tlsName := name + "." + tlsKey
				switch tlsKey {
				case "verify":
					if json.Unmarshal(tlsValue, &target.TLSVerifyPeer) != nil {
						return errors.New(tlsName)
					}
				case "ca", "cert", "key":
					var text string
					if json.Unmarshal(tlsValue, &text) != nil || len(text) > 1024 {
						return errors.New(tlsName)
					}
					switch tlsKey {
					case "ca":
						target.TLSCAFile = text
					case "cert":
						target.TLSClientCert = text
					case "key":
						target.TLSClientKey = text
					}
				default:
					return errors.New(tlsName)
				}
				*changed = append(*changed, tlsName)
			}
			continue
		}
		switch key {
		case "debug":
			if json.Unmarshal(value, &target.ForwardDebug) != nil {
				return errors.New(name)
			}
		case "address", "transport", "facility":
			var text string
			if json.Unmarshal(value, &text) != nil || len(text) > 1024 {
				return errors.New(name)
			}
			switch key {
			case "address":
				target.Address = text
			case "transport":
				target.Transport = text
			case "facility":
				target.Facility = text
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
