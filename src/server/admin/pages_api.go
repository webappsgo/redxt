package admin

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/user"
)

type pageAPIContent struct {
	Format string `json:"format"`
	Body   any    `json:"body"`
}

func pageContent(entry config.BrandingContent) pageAPIContent {
	var body any = entry.Body.Text
	if entry.Body.IsMap {
		body = entry.Body.Translations
	}
	return pageAPIContent{Format: entry.Format, Body: body}
}

func (h *Handler) contactPageAPIView() map[string]any {
	contact := h.config.Server.Pages.Contact
	return map[string]any{
		"enabled":         contact.Enabled,
		"recipient_email": h.config.Server.Contact.General.Email,
		"captcha":         contact.Captcha,
		"success_message": contact.SuccessMessage,
	}
}

func (h *Handler) apiPages(w http.ResponseWriter, r *http.Request) {
	_, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	content := make(map[string]pageAPIContent, 3)
	for _, name := range []string{"about", "privacy", "terms"} {
		if entry, exists := h.config.Branding.Content[name]; exists {
			content[name] = pageContent(entry)
		}
	}
	_ = apierror.SendOK(w, map[string]any{
		"content": content,
		"contact": h.contactPageAPIView(),
		"help":    map[string]any{"content": h.config.Server.Pages.Help.Content, "mcp": h.config.Server.Pages.Help.MCP},
	})
}

func (h *Handler) apiPage(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	name := r.PathValue("page")
	switch name {
	case "about", "privacy", "terms":
		entry, exists := h.config.Branding.Content[name]
		if r.Method == http.MethodDelete {
			if !h.requireGlobalAdminAPI(w, auth) {
				return
			}
			if !exists {
				_ = apierror.SendOK(w, map[string]bool{"reset": true})
				return
			}
			before := h.config.Branding.Content
			next := make(map[string]config.BrandingContent, len(before)-1)
			for key, value := range before {
				if key != name {
					next[key] = value
				}
			}
			h.config.Branding.Content = next
			if err := h.config.Save(); err != nil {
				h.config.Branding.Content = before
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			_ = apierror.SendOK(w, map[string]bool{"reset": true})
			return
		}
		if r.Method == http.MethodGet {
			if !exists {
				_ = apierror.SendOK(w, pageAPIContent{Format: "md", Body: ""})
				return
			}
			_ = apierror.SendOK(w, pageContent(entry))
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		var input struct {
			Format string          `json:"format"`
			Body   json.RawMessage `json:"body"`
		}
		if !decodePageJSON(w, r, &input) || len(input.Body) == 0 {
			return
		}
		candidate := config.BrandingContent{Format: strings.TrimSpace(input.Format)}
		if candidate.Format == "" {
			candidate.Format = "md"
		}
		var plain string
		if json.Unmarshal(input.Body, &plain) == nil {
			candidate.Body = config.LocalizedBody{Text: plain, Present: true}
		} else {
			var translations map[string]string
			if json.Unmarshal(input.Body, &translations) != nil || len(translations) == 0 {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				return
			}
			candidate.Body = config.LocalizedBody{Translations: translations, IsMap: true, Present: true}
		}
		before := h.config.Branding.Content
		next := make(map[string]config.BrandingContent, len(before)+1)
		for key, value := range before {
			next[key] = value
		}
		next[name] = candidate
		h.config.Branding.Content = next
		if !validPageContent(name, candidate) {
			h.config.Branding.Content = before
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		if err := h.config.Save(); err != nil {
			h.config.Branding.Content = before
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, pageContent(h.config.Branding.Content[name]))
	case "contact":
		if r.Method == http.MethodPatch {
			if !h.requireGlobalAdminAPI(w, auth) {
				return
			}
			var input struct {
				Enabled        *bool   `json:"enabled"`
				RecipientEmail *string `json:"recipient_email"`
				Captcha        *string `json:"captcha"`
				SuccessMessage *string `json:"success_message"`
			}
			if !decodePageJSON(w, r, &input) {
				return
			}
			previous := h.config.Server.Pages.Contact
			previousRecipient := h.config.Server.Contact.General.Email
			candidate := previous
			if input.Enabled != nil {
				candidate.Enabled = *input.Enabled
			}
			if input.Captcha != nil {
				candidate.Captcha = strings.ToLower(strings.TrimSpace(*input.Captcha))
			}
			if input.RecipientEmail != nil {
				recipient := strings.TrimSpace(*input.RecipientEmail)
				if recipient != "" {
					validated, err := user.ValidateEmail(recipient)
					if err != nil {
						validation := apierror.New(apierror.CodeValidationFailed)
						validation.HTTPStatusCode = http.StatusUnprocessableEntity
						_ = apierror.SendError(w, validation)
						return
					}
					recipient = validated
				}
				h.config.Server.Contact.General.Email = recipient
			}
			if input.SuccessMessage != nil {
				candidate.SuccessMessage = strings.TrimSpace(*input.SuccessMessage)
			}
			if (candidate.Captcha != "simple" && candidate.Captcha != "recaptcha" && candidate.Captcha != "hcaptcha") || len(candidate.SuccessMessage) > 500 {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				return
			}
			h.config.Server.Pages.Contact = candidate
			if err := h.config.Save(); err != nil {
				h.config.Server.Pages.Contact = previous
				h.config.Server.Contact.General.Email = previousRecipient
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			_ = apierror.SendOK(w, h.contactPageAPIView())
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		_ = apierror.SendOK(w, h.contactPageAPIView())
	case "help":
		if r.Method == http.MethodDelete {
			if !h.requireGlobalAdminAPI(w, auth) {
				return
			}
			previousContent := h.config.Server.Pages.Help.Content
			previous := h.config.Server.Pages.Help.MCP
			h.config.Server.Pages.Help.Content = ""
			h.config.Server.Pages.Help.MCP = config.DefaultMCPHelp
			if err := h.config.Save(); err != nil {
				h.config.Server.Pages.Help.Content = previousContent
				h.config.Server.Pages.Help.MCP = previous
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			_ = apierror.SendOK(w, map[string]bool{"reset": true})
			return
		}
		if r.Method == http.MethodGet {
			_ = apierror.SendOK(w, map[string]string{"content": h.config.Server.Pages.Help.Content, "mcp": h.config.Server.Pages.Help.MCP})
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		var input struct {
			Content *string `json:"content"`
			MCP     *string `json:"mcp"`
		}
		if !decodePageJSON(w, r, &input) || input.Content == nil && input.MCP == nil || input.Content != nil && (len(*input.Content) > maxHelpMarkdownBytes || !utf8.ValidString(*input.Content)) || input.MCP != nil && (len(*input.MCP) == 0 || len(*input.MCP) > maxHelpMarkdownBytes || !utf8.ValidString(*input.MCP)) {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		previousContent := h.config.Server.Pages.Help.Content
		previous := h.config.Server.Pages.Help.MCP
		if input.Content != nil {
			h.config.Server.Pages.Help.Content = *input.Content
		}
		if input.MCP != nil {
			h.config.Server.Pages.Help.MCP = *input.MCP
		}
		if err := h.config.Save(); err != nil {
			h.config.Server.Pages.Help.Content = previousContent
			h.config.Server.Pages.Help.MCP = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, map[string]string{"content": h.config.Server.Pages.Help.Content, "mcp": h.config.Server.Pages.Help.MCP})
	default:
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	}
}

func (h *Handler) apiPagePreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	name := r.PathValue("page")
	if name != "about" && name != "privacy" && name != "terms" && name != "help" {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	var input struct {
		Format string `json:"format"`
		Body   string `json:"body"`
	}
	if !decodePageJSON(w, r, &input) {
		return
	}
	if name == "help" {
		input.Format = "md"
	}
	rendered, err := markdown.RenderOperator(input.Format, input.Body, false)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	_ = apierror.SendOK(w, map[string]string{"html": string(rendered)})
}

func decodePageJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	return true
}

func validPageContent(name string, entry config.BrandingContent) bool {
	validName := name == "about" || name == "privacy" || name == "terms" || name == "footer"
	validFormat := entry.Format == "md" || entry.Format == "html" || entry.Format == "txt"
	if name == "footer" {
		validFormat = entry.Format == "html"
	}
	if !validName || !validFormat || !entry.Body.Present || entry.Body.Invalid {
		return false
	}
	validate := func(body string) bool {
		if len(body) > 256*1024 {
			return false
		}
		_, err := markdown.RenderOperator(entry.Format, body, name == "footer")
		return err == nil
	}
	if entry.Body.IsMap {
		if len(entry.Body.Translations) == 0 {
			return false
		}
		for _, body := range entry.Body.Translations {
			if !validate(body) {
				return false
			}
		}
		return true
	}
	return validate(entry.Body.Text)
}
