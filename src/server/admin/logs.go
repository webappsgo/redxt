package admin

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	commonformat "github.com/webappsgo/redxt/src/common/format"
)

const (
	maxLogBytes = 8 << 20
	logPageSize = 100
)

type logPageData struct {
	Type          string
	Types         []string
	Search        string
	Since         string
	Until         string
	ExportLimit   int
	ExportFormats []string
	Lines         []string
	Page          int
	PageDisplay   string
	Pages         int
	PagesDisplay  string
	Previous      int
	Next          int
	Limit         int
	LimitOptions  []logLimitOption
	CanClear      bool
	RefreshURL    string
	RefreshActive bool
}

type logLimitOption struct {
	Value   int
	Display string
}

func (h *Handler) logTypes() map[string]string {
	logs := h.config.Logs
	result := map[string]string{
		"access":   logs.Access.Filename,
		"server":   logs.Server.Filename,
		"error":    logs.Error.Filename,
		"audit":    logs.Audit.Filename,
		"security": logs.Security.Filename,
	}
	if logs.Debug.Enabled {
		result["debug"] = logs.Debug.Filename
	}
	for serviceID, streams := range logs.Protocol {
		for logID, logFile := range streams {
			result["protocol."+serviceID+"."+logID] = logFile.Filename
		}
	}
	return result
}

func (h *Handler) logPath(kind string) (string, bool) {
	filename, ok := h.logTypes()[kind]
	if !ok || h.logRoot == "" || filename == "" || filepath.Base(filename) != filename {
		return "", false
	}
	root, err := filepath.EvalSymlinks(h.logRoot)
	if err != nil {
		return "", false
	}
	path := filepath.Join(root, filename)
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		if filepath.Dir(resolved) != root {
			return "", false
		}
		return resolved, true
	}
	if !os.IsNotExist(err) {
		return "", false
	}
	return path, true
}

func (h *Handler) logsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	kind := r.PathValue("type")
	if kind == "" {
		kind = r.URL.Query().Get("type")
	}
	if r.URL.Path == h.config.AdminBasePath()+"/logs/audit" {
		kind = "audit"
	}
	if kind == "" {
		kind = "access"
	}
	if _, ok := h.logPath(kind); !ok {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query().Get("q")
	if q == "" {
		q = r.URL.Query().Get("search")
	}
	data := logPageData{Type: kind, Search: q, Since: r.URL.Query().Get("since"), Until: r.URL.Query().Get("until"), ExportLimit: 100000, Page: 1, Limit: 100, CanClear: kind != "audit", RefreshActive: r.URL.Query().Get("refresh") == "30"}
	if value := r.URL.Query().Get("refresh"); value != "" && value != "30" {
		http.Error(w, h.translate(w, r, "admin_logs.filter_error"), http.StatusUnprocessableEntity)
		return
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > maxLogExportEntries {
			h.renderErr(w, r, http.StatusUnprocessableEntity, "adminlogs", h.translate(w, r, "admin_logs.title"), data, h.translate(w, r, "admin_logs.filter_error"))
			return
		}
		data.ExportLimit = limit
	}
	since, err := parseOptionalUTC(data.Since)
	if err != nil {
		h.renderErr(w, r, http.StatusUnprocessableEntity, "adminlogs", h.translate(w, r, "admin_logs.title"), data, h.translate(w, r, "admin_logs.filter_error"))
		return
	}
	until, err := parseOptionalUTC(data.Until)
	if err != nil || !since.IsZero() && !until.IsZero() && since.After(until) {
		h.renderErr(w, r, http.StatusUnprocessableEntity, "adminlogs", h.translate(w, r, "admin_logs.title"), data, h.translate(w, r, "admin_logs.filter_error"))
		return
	}
	lang := requestLanguage(h.config, w, r)
	for _, limit := range []int{100, 500, 1000} {
		data.LimitOptions = append(data.LimitOptions, logLimitOption{Value: limit, Display: commonformat.CountInLanguage(int64(limit), lang)})
	}
	if requested, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && (requested == 500 || requested == 1000) {
		data.Limit = requested
	}
	for name := range h.logTypes() {
		data.Types = append(data.Types, name)
	}
	sort.Strings(data.Types)
	data.ExportFormats = []string{"text", "json"}
	if kind == "security" && h.config.Logs.Security.Format == "cef" {
		data.ExportFormats = append(data.ExportFormats, "cef")
	}
	if requested, err := strconv.Atoi(r.URL.Query().Get("page")); !data.RefreshActive && err == nil && requested > 0 {
		data.Page = requested
	}
	path, ok := h.logPath(kind)
	if ok {
		if f, err := os.Open(path); err == nil {
			if _, err = f.Seek(-maxLogBytes, io.SeekEnd); err != nil {
				_, _ = f.Seek(0, io.SeekStart)
			}
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 64*1024), 1<<20)
			for scanner.Scan() {
				line := scanner.Text()
				at, hasTime := logLineTime(line)
				if data.Search != "" && !strings.Contains(line, data.Search) || !since.IsZero() && (!hasTime || at.Before(since)) || !until.IsZero() && (!hasTime || at.After(until)) {
					continue
				}
				data.Lines = append(data.Lines, line)
			}
			_ = f.Close()
		}
	}
	if len(data.Lines) > 2000 {
		data.Lines = data.Lines[len(data.Lines)-2000:]
	}
	if len(data.Lines) > data.Limit {
		data.Lines = data.Lines[len(data.Lines)-data.Limit:]
	}
	for left, right := 0, len(data.Lines)-1; left < right; left, right = left+1, right-1 {
		data.Lines[left], data.Lines[right] = data.Lines[right], data.Lines[left]
	}
	data.Pages = (len(data.Lines) + logPageSize - 1) / logPageSize
	if data.Pages == 0 {
		data.Pages = 1
	}
	if data.Page > data.Pages {
		data.Page = data.Pages
	}
	data.RefreshURL = logRefreshURL(h.config.AdminBasePath(), kind, data)
	data.PageDisplay = commonformat.CountInLanguage(int64(data.Page), lang)
	data.PagesDisplay = commonformat.CountInLanguage(int64(data.Pages), lang)
	data.Previous = data.Page - 1
	data.Next = data.Page + 1
	start := (data.Page - 1) * logPageSize
	end := start + logPageSize
	if end > len(data.Lines) {
		end = len(data.Lines)
	}
	data.Lines = data.Lines[start:end]
	p := h.page(w, r, h.translate(w, r, "admin_logs.title"), data)
	if data.RefreshActive {
		p.MetaRefreshSeconds = 30
	}
	if err := h.templates.Render(w, http.StatusOK, "adminlogs", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func logRefreshURL(base, kind string, data logPageData) string {
	query := url.Values{}
	if data.Search != "" {
		query.Set("q", data.Search)
	}
	if data.Since != "" {
		query.Set("since", data.Since)
	}
	if data.Until != "" {
		query.Set("until", data.Until)
	}
	if data.Limit != 100 {
		query.Set("limit", strconv.Itoa(data.Limit))
	}
	if !data.RefreshActive {
		query.Set("refresh", "30")
	}
	if data.RefreshActive && data.Page > 1 {
		query.Set("page", strconv.Itoa(data.Page))
	}
	path := base + "/logs/" + url.PathEscape(kind)
	if encoded := query.Encode(); encoded != "" {
		return path + "?" + encoded
	}
	return path
}

func (h *Handler) downloadLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	kind := r.PathValue("type")
	path, ok := h.logPath(kind)
	if !ok {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(path)))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, io.LimitReader(f, 64<<20))
}

func (h *Handler) clearLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminlogs", h.translate(w, r, "admin_logs.title"), logPageData{}, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	kind := r.PathValue("type")
	if formValue(r, "confirm") != "CLEAR" {
		h.renderErr(w, r, http.StatusBadRequest, "adminlogs", h.translate(w, r, "admin_logs.title"), logPageData{Type: kind}, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	if kind == "audit" {
		http.Error(w, h.translate(w, r, "admin_logs.audit_readonly"), http.StatusForbidden)
		return
	}
	path, ok := h.logPath(kind)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := os.Truncate(path, 0); err != nil {
		http.Error(w, h.translate(w, r, "admin_logs.clear_error"), http.StatusInternalServerError)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/logs/"+kind)
}
