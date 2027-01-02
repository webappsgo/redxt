package admin

import (
	"net/http"
	"strings"
	"unicode/utf8"
)

const maxHelpMarkdownBytes = 64 << 10

type helpPagesData struct {
	Content string
	MCP     string
}

func (h *Handler) helpPagesPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.NotFound(w, r)
		return
	}
	data := helpPagesData{Content: h.config.Server.Pages.Help.Content, MCP: h.config.Server.Pages.Help.MCP}
	page := h.page(w, r, h.translate(w, r, "admin_pages.title"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_pages.saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminpages", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveHelpPages(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderHelpPagesError(w, r, http.StatusBadRequest, "admin_panel.form_error", h.config.Server.Pages.Help.Content, h.config.Server.Pages.Help.MCP)
		return
	}
	content := strings.TrimSpace(r.PostFormValue("content"))
	if len(content) > maxHelpMarkdownBytes || !utf8.ValidString(content) {
		h.renderHelpPagesError(w, r, http.StatusBadRequest, "admin_panel.settings_validation_error", content, h.config.Server.Pages.Help.MCP)
		return
	}
	mcpContent := strings.TrimSpace(r.PostFormValue("mcp"))
	if mcpContent == "" || len(mcpContent) > maxHelpMarkdownBytes || !utf8.ValidString(mcpContent) {
		h.renderHelpPagesError(w, r, http.StatusBadRequest, "admin_panel.settings_validation_error", content, mcpContent)
		return
	}
	previousContent := h.config.Server.Pages.Help.Content
	previous := h.config.Server.Pages.Help.MCP
	h.config.Server.Pages.Help.Content = content
	h.config.Server.Pages.Help.MCP = mcpContent
	if err := h.config.Save(); err != nil {
		h.config.Server.Pages.Help.Content = previousContent
		h.config.Server.Pages.Help.MCP = previous
		h.renderHelpPagesError(w, r, http.StatusInternalServerError, "admin_panel.settings_save_error", previousContent, previous)
		return
	}
	if h.audit != nil {
		h.audit("admin.pages.help", admin.Username, map[string]any{"bytes": len(content)}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/pages/help?saved=1")
}

func (h *Handler) renderHelpPagesError(w http.ResponseWriter, r *http.Request, status int, message string, content, mcp string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, message), status)
		return
	}
	data := helpPagesData{Content: content, MCP: mcp}
	page := h.page(w, r, h.translate(w, r, "admin_pages.title"), data)
	page.Error = h.translate(w, r, message)
	if err := h.templates.Render(w, status, "adminpages", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
