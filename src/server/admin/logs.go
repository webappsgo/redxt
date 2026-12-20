package admin

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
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
	Type         string
	Types        []string
	Search       string
	Lines        []string
	Page         int
	PageDisplay  string
	Pages        int
	PagesDisplay string
	Previous     int
	Next         int
	Limit        int
	LimitOptions []logLimitOption
	CanClear     bool
	AutoRefresh  bool
}

type logLimitOption struct {
	Value   int
	Display string
}

func (h *Handler) logTypes() map[string]string {
	logs := h.config.Server.Logs
	result := map[string]string{
		"access":   logs.Access.Filename,
		"error":    logs.Error.Filename,
		"audit":    logs.Audit.Filename,
		"security": logs.Security.Filename,
	}
	if logs.Debug.Enabled {
		result["debug"] = logs.Debug.Filename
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
	kind := r.URL.Query().Get("type")
	if r.URL.Path == h.config.AdminBasePath()+"/logs/audit" {
		kind = "audit"
	}
	if _, ok := h.logPath(kind); !ok {
		kind = "access"
	}
	data := logPageData{Type: kind, Search: strings.TrimSpace(r.URL.Query().Get("search")), Page: 1, Limit: 100, CanClear: kind != "audit", AutoRefresh: r.URL.Query().Get("refresh") == "1"}
	lang := requestLanguage(h.config, w, r)
	for _, limit := range []int{100, 500, 1000} {
		data.LimitOptions = append(data.LimitOptions, logLimitOption{Value: limit, Display: commonformat.CountInLanguage(int64(limit), lang)})
	}
	if requested, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && (requested == 500 || requested == 1000) {
		data.Limit = requested
	}
	if data.AutoRefresh {
		w.Header().Set("Refresh", "15")
	}
	for name := range h.logTypes() {
		data.Types = append(data.Types, name)
	}
	sort.Strings(data.Types)
	if requested, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && requested > 0 {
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
				if data.Search == "" || strings.Contains(strings.ToLower(line), strings.ToLower(data.Search)) {
					data.Lines = append(data.Lines, line)
				}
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
	data.Pages = (len(data.Lines) + logPageSize - 1) / logPageSize
	if data.Pages == 0 {
		data.Pages = 1
	}
	if data.Page > data.Pages {
		data.Page = data.Pages
	}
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
	if err := h.templates.Render(w, http.StatusOK, "adminlogs", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) downloadLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	kind := r.URL.Query().Get("type")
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
	redirect(w, r, h.config.AdminBasePath()+"/logs?type="+kind)
}
