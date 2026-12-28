package admin

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

const maxLogExportEntries = 100000
const maxLogExportBytes = 100 << 20

type logExportEntry struct {
	Time     time.Time
	Line     string
	TooLarge bool
}

type fail2banFile struct {
	File      string `json:"file"`
	InstallTo string `json:"install_to"`
	Content   string `json:"content"`
}

func (h *Handler) apiLogExport(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	h.writeLogExport(w, r, auth.actor)
}

func (h *Handler) webLogExport(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	h.writeLogExport(w, r, admin.Username)
}

func (h *Handler) writeLogExport(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	kind := r.PathValue("type")
	path, ok := h.logPath(kind)
	if !ok {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" && !(format == "cef" && kind == "security" && h.config.Logs.Security.Format == "cef") {
		logExportError(w, "format")
		return
	}
	limit := maxLogExportEntries
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxLogExportEntries {
			logExportError(w, "limit")
			return
		}
		limit = parsed
	}
	since, err := parseOptionalUTC(r.URL.Query().Get("since"))
	if err != nil {
		logExportError(w, "since")
		return
	}
	until, err := parseOptionalUTC(r.URL.Query().Get("until"))
	if err != nil {
		logExportError(w, "until")
		return
	}
	if until.IsZero() {
		until = time.Now().UTC()
	}
	if !since.IsZero() && since.After(until) {
		logExportError(w, "since")
		return
	}
	entries, truncated, err := readLogExport(path, r.URL.Query().Get("q"), since, until, limit)
	if err != nil {
		if errors.Is(err, errLogExportTooLarge) {
			_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodePayloadTooLarge, Message: "Export exceeds 100 MiB; narrow the filter.", HTTPStatusCode: http.StatusRequestEntityTooLarge})
			return
		}
		if os.IsNotExist(err) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if _, err := logExportSize(entries, format); err != nil {
		_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodePayloadTooLarge, Message: "Export exceeds 100 MiB; narrow the filter.", HTTPStatusCode: http.StatusRequestEntityTooLarge})
		return
	}
	extension, contentType := ".log", "text/plain; charset=utf-8"
	if format == "json" {
		extension, contentType = ".ndjson", "application/x-ndjson"
	}
	filename := fmt.Sprintf("%s-%s-%s%s", paths.ProjectName(), kind, time.Now().UTC().Format("20060102150405"), extension)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	if truncated {
		w.Header().Set("X-Export-Truncated", "true")
	}
	writeLogExport(w, entries, format)
	h.auditAPI(r.Context(), "log.exported", actor, map[string]any{
		"type": kind, "format": format, "since": r.URL.Query().Get("since"),
		"until": r.URL.Query().Get("until"), "q": r.URL.Query().Get("q"),
		"limit": limit, "count": len(entries),
	}, true)
}

var errLogExportTooLarge = errors.New("log export exceeds maximum size")

func logExportError(w http.ResponseWriter, field string) {
	_ = apierror.SendError(w, apierror.Newf(apierror.CodeValidationFailed, "Validation failed: %s", field))
}

func parseOptionalUTC(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	value, err := time.Parse(time.RFC3339, raw)
	_, offset := value.Zone()
	if err != nil || offset != 0 {
		return time.Time{}, fmt.Errorf("invalid UTC RFC 3339 timestamp")
	}
	return value.UTC(), nil
}

func readLogExport(path, query string, since, until time.Time, limit int) ([]logExportEntry, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = file.Close() }()
	entries := make([]logExportEntry, limit)
	start, count := 0, 0
	storedBytes := 0
	truncated := false
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if query != "" && !strings.Contains(line, query) {
			continue
		}
		at, ok := logLineTime(line)
		if !ok || !since.IsZero() && at.Before(since) || at.After(until) {
			continue
		}
		entry := logExportEntry{Time: at, Line: line}
		if count < limit {
			entries[(start+count)%limit] = entry
			count++
		} else {
			truncated = true
			if !entries[start].TooLarge {
				storedBytes -= len(entries[start].Line)
			}
			entries[start] = entry
			start = (start + 1) % limit
		}
		storedBytes += len(line)
		if storedBytes > maxLogExportBytes {
			for i := 0; i < count && storedBytes > maxLogExportBytes; i++ {
				index := (start + i) % limit
				if entries[index].TooLarge {
					continue
				}
				storedBytes -= len(entries[index].Line)
				entries[index].Line = ""
				entries[index].TooLarge = true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, false, err
	}
	ordered := make([]logExportEntry, count)
	for i := range ordered {
		ordered[i] = entries[(start+i)%limit]
		if ordered[i].TooLarge {
			return nil, false, errLogExportTooLarge
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Time.Before(ordered[j].Time) })
	return ordered, truncated, nil
}

func logLineTime(line string) (time.Time, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(line), &object) == nil {
		var raw string
		if json.Unmarshal(object["time"], &raw) == nil {
			if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				return parsed.UTC(), true
			}
		}
	}
	if strings.HasPrefix(line, "<") {
		fields := strings.Fields(line)
		if len(fields) > 2 {
			if parsed, err := time.Parse(time.RFC3339Nano, fields[1]); err == nil {
				return parsed.UTC(), true
			}
		}
	}
	if strings.HasPrefix(line, "CEF:") {
		if separator := strings.LastIndexByte(line, '|'); separator >= 0 {
			for _, field := range strings.Fields(line[separator+1:]) {
				if !strings.HasPrefix(field, "rt=") {
					continue
				}
				value := strings.TrimPrefix(field, "rt=")
				if millis, err := strconv.ParseInt(value, 10, 64); err == nil {
					return time.UnixMilli(millis).UTC(), true
				}
				if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
					return parsed.UTC(), true
				}
			}
		}
	}
	if len(line) >= 25 {
		if parsed, err := time.Parse(time.RFC3339Nano, line[:25]); err == nil {
			return parsed.UTC(), true
		}
	}
	open, close := strings.IndexByte(line, '['), strings.IndexByte(line, ']')
	if open >= 0 && close > open {
		if parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", line[open+1:close]); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func logExportSize(entries []logExportEntry, format string) (int, error) {
	size := 0
	for _, entry := range entries {
		if format != "json" {
			size += len(entry.Line) + 1
			if size > maxLogExportBytes {
				return 0, errLogExportTooLarge
			}
			continue
		}
		value := map[string]any{"time": entry.Time.UTC().Format(time.RFC3339), "line": entry.Line}
		var stored any
		if json.Unmarshal([]byte(entry.Line), &stored) == nil {
			value = map[string]any{"time": entry.Time.UTC().Format(time.RFC3339), "entry": stored}
		}
		line, err := json.Marshal(value)
		if err != nil {
			return 0, err
		}
		size += len(line) + 1
		if size > maxLogExportBytes {
			return 0, errLogExportTooLarge
		}
	}
	return size, nil
}

func writeLogExport(w http.ResponseWriter, entries []logExportEntry, format string) {
	for _, entry := range entries {
		if format != "json" {
			_, _ = io.WriteString(w, entry.Line+"\n")
			continue
		}
		value := map[string]any{"time": entry.Time.UTC().Format(time.RFC3339), "line": entry.Line}
		var stored any
		if json.Unmarshal([]byte(entry.Line), &stored) == nil {
			value = map[string]any{"time": entry.Time.UTC().Format(time.RFC3339), "entry": stored}
		}
		line, err := json.Marshal(value)
		if err != nil {
			return
		}
		_, _ = w.Write(append(line, '\n'))
	}
}

func (h *Handler) apiFail2ban(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if h.config.Logs.Security.Format != "fail2ban" {
		_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeConflict, Message: "Fail2ban rules require the security log format to be fail2ban.", HTTPStatusCode: http.StatusConflict})
		return
	}
	filter, jail := h.fail2banFiles()
	switch r.URL.Query().Get("part") {
	case "filter", "jail":
		selected := filter
		if r.URL.Query().Get("part") == "jail" {
			selected = jail
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", selected.File))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(selected.Content))
	default:
		_ = apierror.SendOK(w, map[string]any{"filter": filter, "jail": jail})
	}
}

func (h *Handler) fail2banFiles() (fail2banFile, fail2banFile) {
	name := paths.ProjectName()
	filter := `[Definition]
failregex = ^\S+ \[security\] Failed login attempt from <HOST> for user .*$
            ^\S+ \[security\] Rate limit exceeded from <HOST>$
`
	jail := fmt.Sprintf("[%s]\nenabled  = true\nfilter   = %s\nlogpath  = %s\nmaxretry = 5\n", name, name, filepath.Join(h.logRoot, "security.log"))
	return fail2banFile{File: name + ".conf", InstallTo: "/etc/fail2ban/filter.d/", Content: filter},
		fail2banFile{File: name + ".local", InstallTo: "/etc/fail2ban/jail.d/", Content: jail}
}
