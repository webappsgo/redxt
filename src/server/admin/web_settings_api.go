package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

type webAdminSettingsView struct {
	Web struct {
		CORS    string `json:"cors"`
		Headers struct {
			ClearSiteDataOnLogout            bool `json:"clear_site_data_on_logout"`
			ClearSiteDataOnAccountDelete     bool `json:"clear_site_data_on_account_delete"`
			ClearSiteDataOnConsentWithdrawal bool `json:"clear_site_data_on_consent_withdrawal"`
			ClearSiteDataExecutionContexts   bool `json:"clear_site_data_execution_contexts"`
		} `json:"headers"`
	} `json:"web"`
	Healthz struct {
		Root struct {
			Enabled bool `json:"enabled"`
		} `json:"root"`
	} `json:"healthz"`
	WellKnown []webWellKnownEntry `json:"well_known"`
}

type webWellKnownEntry struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Source string `json:"source"`
	Status string `json:"status"`
}

type webRobotsView struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

type webRobotsPatch struct {
	Allow json.RawMessage `json:"allow"`
	Deny  json.RawMessage `json:"deny"`
}

type webSecurityView struct {
	Contact    []string `json:"contact"`
	Expires    string   `json:"expires"`
	Keyservers []string `json:"keyservers"`
}

type webSecurityPatch struct {
	Contact    json.RawMessage `json:"contact"`
	Expires    json.RawMessage `json:"expires"`
	Keyservers json.RawMessage `json:"keyservers"`
}

type webAdminSettingsPatch struct {
	CORS    *string `json:"cors"`
	Headers *struct {
		ClearSiteDataOnLogout            *bool `json:"clear_site_data_on_logout"`
		ClearSiteDataOnAccountDelete     *bool `json:"clear_site_data_on_account_delete"`
		ClearSiteDataOnConsentWithdrawal *bool `json:"clear_site_data_on_consent_withdrawal"`
		ClearSiteDataExecutionContexts   *bool `json:"clear_site_data_execution_contexts"`
	} `json:"headers"`
}

type webAdminSettingPatchEnvelope struct {
	Web     *webAdminSettingsPatch `json:"web"`
	Healthz *struct {
		Root *struct {
			Enabled *bool `json:"enabled"`
		} `json:"root"`
	} `json:"healthz"`
}

type webWellKnownPreviewView struct {
	Path        string `json:"path"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Source      string `json:"source"`
	Status      string `json:"status"`
}

func (h *Handler) apiWebSettings(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = apierror.SendOK(w, h.webAdminSettingsAPIView(r))
	case http.MethodPatch:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		var request webAdminSettingPatchEnvelope
		if !decodePageJSON(w, r, &request) {
			return
		}
		if request.Web == nil && request.Healthz == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if (request.Healthz != nil && request.Healthz.Root != nil && request.Healthz.Root.Enabled == nil) || (request.Healthz != nil && request.Healthz.Root == nil) || (request.Web != nil && request.Web.Headers != nil && request.Web.Headers.ClearSiteDataOnLogout == nil && request.Web.Headers.ClearSiteDataOnAccountDelete == nil && request.Web.Headers.ClearSiteDataOnConsentWithdrawal == nil && request.Web.Headers.ClearSiteDataExecutionContexts == nil && request.Web.CORS == nil) || (request.Web != nil && request.Web.Headers == nil && request.Web.CORS == nil) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if request.Web != nil && request.Web.CORS != nil {
			if err := config.ValidateCORS(strings.TrimSpace(*request.Web.CORS)); err != nil {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "web.cors is invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
		}
		previousCORS := h.config.Web.CORS
		previousHeaders := h.config.Web.Headers
		previousRoot := h.config.Server.Healthz.Root
		if request.Web != nil {
			if request.Web.CORS != nil {
				h.config.Web.CORS = strings.TrimSpace(*request.Web.CORS)
			}
			if headers := request.Web.Headers; headers != nil {
				if headers.ClearSiteDataOnLogout != nil {
					h.config.Web.Headers.ClearSiteDataOnLogout = *headers.ClearSiteDataOnLogout
				}
				if headers.ClearSiteDataOnAccountDelete != nil {
					h.config.Web.Headers.ClearSiteDataOnAccountDelete = *headers.ClearSiteDataOnAccountDelete
				}
				if headers.ClearSiteDataOnConsentWithdrawal != nil {
					h.config.Web.Headers.ClearSiteDataOnConsentWithdrawal = *headers.ClearSiteDataOnConsentWithdrawal
				}
				if headers.ClearSiteDataExecutionContexts != nil {
					h.config.Web.Headers.ClearSiteDataExecutionContexts = *headers.ClearSiteDataExecutionContexts
				}
			}
		}
		if request.Healthz != nil && request.Healthz.Root != nil {
			h.config.Server.Healthz.Root.Enabled = *request.Healthz.Root.Enabled
		}
		if err := h.config.Save(); err != nil {
			h.config.Web.CORS = previousCORS
			h.config.Web.Headers = previousHeaders
			h.config.Server.Healthz.Root = previousRoot
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"sections": []string{"web.cors", "web.headers.clear_site_data_*", "healthz.root.enabled"}}, true)
		_ = apierror.SendOK(w, h.webAdminSettingsAPIView(r))
	default:
		w.Header().Set("Allow", "GET, HEAD, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) webAdminSettingsAPIView(r *http.Request) webAdminSettingsView {
	var view webAdminSettingsView
	view.Web.CORS = h.config.Web.CORS
	view.Web.Headers.ClearSiteDataOnLogout = h.config.Web.Headers.ClearSiteDataOnLogout
	view.Web.Headers.ClearSiteDataOnAccountDelete = h.config.Web.Headers.ClearSiteDataOnAccountDelete
	view.Web.Headers.ClearSiteDataOnConsentWithdrawal = h.config.Web.Headers.ClearSiteDataOnConsentWithdrawal
	view.Web.Headers.ClearSiteDataExecutionContexts = h.config.Web.Headers.ClearSiteDataExecutionContexts
	view.Healthz.Root.Enabled = h.config.Server.Healthz.Root.Enabled
	view.WellKnown = h.webWellKnownEntries(r)
	return view
}

func (h *Handler) apiWebRobots(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = apierror.SendOK(w, webRobotsView{Allow: append([]string(nil), h.config.Web.Robots.Allow...), Deny: append([]string(nil), h.config.Web.Robots.Deny...)})
	case http.MethodPatch:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		var request webRobotsPatch
		if !decodePageJSON(w, r, &request) {
			return
		}
		allow := append([]string(nil), h.config.Web.Robots.Allow...)
		deny := append([]string(nil), h.config.Web.Robots.Deny...)
		if len(request.Allow) != 0 {
			var err error
			allow, err = decodeRobotsList(request.Allow)
			if err != nil {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "web.robots.allow is invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
		}
		if len(request.Deny) != 0 {
			var err error
			deny, err = decodeRobotsList(request.Deny)
			if err != nil {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "web.robots.deny is invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
		}
		previous := h.config.Web.Robots
		h.config.Web.Robots = config.Robots{Allow: allow, Deny: deny}
		if err := h.config.Save(); err != nil {
			h.config.Web.Robots = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": []string{"web.robots.allow", "web.robots.deny"}}, true)
		_ = apierror.SendOK(w, webRobotsView{Allow: allow, Deny: deny})
	default:
		w.Header().Set("Allow", "GET, HEAD, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiWebRobotsPreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	body := []string{"User-agent: *"}
	for _, route := range h.config.Web.Robots.Allow {
		body = append(body, "Allow: "+route)
	}
	denied := append([]string(nil), h.config.Web.Robots.Deny...)
	denied = append(denied, h.config.AdminBasePath())
	for _, route := range denied {
		body = append(body, "Disallow: "+route)
	}
	if h.publicURLs != nil {
		body = append(body, "Sitemap: "+h.publicURLs.BuildURL(r, "/sitemap.xml"))
	}
	_ = apierror.SendOK(w, map[string]string{"path": "/robots.txt", "content_type": "text/plain; charset=utf-8", "body": strings.Join(body, "\n") + "\n"})
}

func (h *Handler) apiWebSecurity(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = apierror.SendOK(w, h.webSecurityAPIView(r))
	case http.MethodPatch:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		var request webSecurityPatch
		if !decodePageJSON(w, r, &request) {
			return
		}
		reportURL := h.config.Web.Security.ReportURL
		securityEmail := h.config.Server.Contact.Security.Email
		expires := h.config.Web.Security.Expires
		keyservers := append([]string(nil), h.config.Web.Security.Keyservers...)
		if len(request.Contact) != 0 {
			if strings.TrimSpace(string(request.Contact)) == "null" {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			var contacts []string
			if err := json.Unmarshal(request.Contact, &contacts); err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			updatedReport, updatedEmail, err := h.applyWebSecurityContacts(r, contacts, reportURL, securityEmail)
			if err != nil {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "security.txt Contact values are invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
			reportURL, securityEmail = updatedReport, updatedEmail
		}
		if len(request.Expires) != 0 {
			if strings.TrimSpace(string(request.Expires)) == "null" {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			if err := json.Unmarshal(request.Expires, &expires); err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			parsed, err := time.Parse(time.RFC3339, expires)
			if err != nil || !parsed.After(time.Now().UTC()) {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "security.txt Expires must be a future RFC 3339 time", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
		}
		if len(request.Keyservers) != 0 {
			if strings.TrimSpace(string(request.Keyservers)) == "null" {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			if err := json.Unmarshal(request.Keyservers, &keyservers); err != nil || !validWebKeyservers(keyservers) {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "web.security.keyservers is invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
			for i := range keyservers {
				keyservers[i] = strings.ToLower(strings.TrimSpace(keyservers[i]))
			}
		}
		previousReportURL := h.config.Web.Security.ReportURL
		previousEmail := h.config.Server.Contact.Security.Email
		previousExpires := h.config.Web.Security.Expires
		previousKeyservers := append([]string(nil), h.config.Web.Security.Keyservers...)
		h.config.Web.Security.ReportURL = reportURL
		h.config.Server.Contact.Security.Email = securityEmail
		h.config.Web.Security.Expires = expires
		h.config.Web.Security.Keyservers = keyservers
		if err := h.config.Save(); err != nil {
			h.config.Web.Security.ReportURL = previousReportURL
			h.config.Server.Contact.Security.Email = previousEmail
			h.config.Web.Security.Expires = previousExpires
			h.config.Web.Security.Keyservers = previousKeyservers
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": []string{"web.security.report_url", "web.security.expires", "web.security.keyservers", "contact.security.email"}}, true)
		_ = apierror.SendOK(w, h.webSecurityAPIView(r))
	default:
		w.Header().Set("Allow", "GET, HEAD, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiWebSecurityPreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	contentType, body, source, status, err := h.getWellKnownPreview(r, "security.txt")
	if err != nil {
		_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeServerError, HTTPStatusCode: http.StatusServiceUnavailable})
		return
	}
	_ = apierror.SendOK(w, webWellKnownPreviewView{Path: "/.well-known/security.txt", ContentType: contentType, Body: body, Source: source, Status: status})
}

func (h *Handler) apiWebWellKnown(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"entries": h.webWellKnownEntries(r)})
}

func (h *Handler) apiWebWellKnownPreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	name := r.PathValue("name")
	contentType, body, source, status, err := h.getWellKnownPreview(r, name)
	if errors.Is(err, errWebWellKnownUnavailable) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err != nil {
		_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeServerError, HTTPStatusCode: http.StatusServiceUnavailable})
		return
	}
	path := "/.well-known/" + name
	_ = apierror.SendOK(w, webWellKnownPreviewView{Path: path, ContentType: contentType, Body: body, Source: source, Status: status})
}

func (h *Handler) webSecurityAPIView(r *http.Request) webSecurityView {
	contacts := make([]string, 0, 3)
	if value := strings.TrimSpace(h.config.Web.Security.ReportURL); value != "" {
		contacts = append(contacts, value)
	}
	if _, body, _, _, err := h.getWellKnownPreview(r, "security.txt"); err == nil {
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "Contact: ") && strings.Contains(line, "/server/contact?security_id=") {
				contacts = append(contacts, strings.TrimSpace(strings.TrimPrefix(line, "Contact: ")))
				break
			}
		}
	}
	if value := strings.TrimSpace(h.config.Server.Contact.Security.Email); value != "" {
		contacts = append(contacts, "mailto:"+value)
	}
	expires := strings.TrimSpace(h.config.Web.Security.Expires)
	if expires == "" || expires == "{1year}" {
		if _, body, _, _, err := h.getWellKnownPreview(r, "security.txt"); err == nil {
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(line, "Expires: ") {
					expires = strings.TrimSpace(strings.TrimPrefix(line, "Expires: "))
					break
				}
			}
		}
	}
	return webSecurityView{Contact: contacts, Expires: expires, Keyservers: append([]string(nil), h.config.Web.Security.Keyservers...)}
}

func (h *Handler) webWellKnownEntries(r *http.Request) []webWellKnownEntry {
	entries := []webWellKnownEntry{
		{Name: "security.txt", Path: "/.well-known/security.txt"},
		{Name: "llms.txt", Path: "/.well-known/llms.txt"},
		{Name: "pgp-key.asc", Path: "/.well-known/pgp-key.asc"},
	}
	for i := range entries {
		_, _, source, status, err := h.getWellKnownPreview(r, entries[i].Name)
		if err != nil {
			entries[i].Source = "unavailable"
			entries[i].Status = "unavailable"
			continue
		}
		entries[i].Source = source
		entries[i].Status = status
	}
	return entries
}

var errWebWellKnownUnavailable = errors.New("admin: well-known entry unavailable")

func (h *Handler) getWellKnownPreview(r *http.Request, name string) (contentType, body, source, status string, err error) {
	if name != "security.txt" && name != "llms.txt" && name != "pgp-key.asc" {
		return "", "", "", "", errWebWellKnownUnavailable
	}
	if h.wellKnownPreview == nil {
		return "", "", "", "", errors.New("admin: well-known preview is not configured")
	}
	return h.wellKnownPreview(r, name)
}

func (h *Handler) applyWebSecurityContacts(r *http.Request, contacts []string, reportURL, email string) (string, string, error) {
	if len(contacts) > 10 {
		return reportURL, email, errors.New("too many contacts")
	}
	seen := make(map[string]struct{}, len(contacts))
	generated := ""
	reportURLSeen := false
	if _, body, _, _, err := h.getWellKnownPreview(r, "security.txt"); err == nil {
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "Contact: ") && strings.Contains(line, "/server/contact?security_id=") {
				generated = strings.TrimSpace(strings.TrimPrefix(line, "Contact: "))
				break
			}
		}
	}
	for _, value := range contacts {
		if _, ok := seen[value]; ok {
			return reportURL, email, errors.New("duplicate contact")
		}
		seen[value] = struct{}{}
		if strings.HasPrefix(value, "mailto:") {
			address := strings.TrimPrefix(value, "mailto:")
			if address == "" {
				email = ""
				continue
			}
			parsed, err := mail.ParseAddress(address)
			if err != nil || parsed.Address != address || strings.ContainsAny(address, "\r\n") {
				return reportURL, email, errors.New("invalid mailto contact")
			}
			email = address
			continue
		}
		if generated != "" && value == generated {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || strings.ContainsAny(value, "\r\n") {
			return reportURL, email, errors.New("invalid report contact")
		}
		if reportURLSeen {
			return reportURL, email, errors.New("multiple report contacts")
		}
		reportURLSeen = true
		reportURL = value
	}
	return reportURL, email, nil
}

func validWebKeyservers(values []string) bool {
	if len(values) > 20 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if !validBareHostname(value) {
			return false
		}
		if _, ok := seen[strings.ToLower(value)]; ok {
			return false
		}
		seen[strings.ToLower(value)] = struct{}{}
	}
	return true
}

func validBareHostname(value string) bool {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || len(value) > 253 || net.ParseIP(value) != nil {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func decodeRobotsList(raw json.RawMessage) ([]string, error) {
	var values []string
	if len(raw) == 0 {
		return nil, errors.New("missing list")
	}
	if err := json.Unmarshal(raw, &values); err != nil || values == nil || len(values) > 100 {
		return nil, errors.New("invalid list")
	}
	seen := make(map[string]struct{}, len(values))
	for i, value := range values {
		value = strings.TrimSpace(value)
		clean := path.Clean(value)
		if len(value) > 2048 || !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#") || strings.Contains(value, "..") || clean != value && clean+"/" != value {
			return nil, fmt.Errorf("invalid path %q", value)
		}
		if _, ok := seen[value]; ok {
			return nil, fmt.Errorf("duplicate path %q", value)
		}
		seen[value] = struct{}{}
		values[i] = value
	}
	return values, nil
}
