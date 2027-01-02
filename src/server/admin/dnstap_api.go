package admin

import (
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

type dnsDnstapSettingsView struct {
	Enabled bool   `json:"enabled"`
	Socket  string `json:"socket"`
}

type dnsDnstapSettingsPatch struct {
	Enabled *bool   `json:"enabled"`
	Socket  *string `json:"socket"`
}

func (h *Handler) apiDNSDnstapSettings(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = apierror.SendOK(w, dnsDnstapSettingsView{Enabled: h.config.DNS.Dnstap.Enabled, Socket: h.config.DNS.Dnstap.Socket})
	case http.MethodPatch:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		var request dnsDnstapSettingsPatch
		if !decodePageJSON(w, r, &request) {
			return
		}
		if request.Enabled == nil && request.Socket == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		candidate := h.config.DNS.Dnstap
		if request.Enabled != nil {
			if h.config.SourceReadOnly("dns.dnstap.enabled") {
				_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
				return
			}
			candidate.Enabled = *request.Enabled
		}
		if request.Socket != nil {
			if h.config.SourceReadOnly("dns.dnstap.socket") {
				_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
				return
			}
			socket, err := config.ValidateDNSDnstapSocket(*request.Socket)
			if err != nil {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "dns.dnstap.socket is invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
			candidate.Socket = socket
		}
		previous := h.config.DNS.Dnstap
		h.config.DNS.Dnstap = candidate
		if err := h.config.Save(); err != nil {
			h.config.DNS.Dnstap = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.dnsDnstapSettingsChanged != nil {
			h.dnsDnstapSettingsChanged(candidate)
		}
		changed := make([]string, 0, 2)
		if request.Enabled != nil {
			changed = append(changed, "dns.dnstap.enabled")
		}
		if request.Socket != nil {
			changed = append(changed, "dns.dnstap.socket")
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": changed}, true)
		_ = apierror.SendOK(w, dnsDnstapSettingsView{Enabled: candidate.Enabled, Socket: strings.TrimSpace(candidate.Socket)})
	default:
		w.Header().Set("Allow", "GET, HEAD, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}
