package admin

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/domain"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

type apiURLSettingsPatch struct {
	Server *struct {
		PublicOrigin *string `json:"public_origin"`
	} `json:"server"`
}

func (h *Handler) apiURLSettings(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		_ = apierror.SendOK(w, urlSettingsAPIView(h))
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
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	var patch apiURLSettingsPatch
	if err := decoder.Decode(&patch); err != nil || patch.Server == nil || patch.Server.PublicOrigin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	value := strings.TrimSpace(*patch.Server.PublicOrigin)
	if value != "" && !config.ValidPublicOrigin(value) {
		urlSettingsValidationError(w, "server.public_origin")
		return
	}
	previousOrigin := h.config.Server.PublicOrigin
	h.config.Server.PublicOrigin = value
	if err := h.config.Save(); err != nil {
		h.config.Server.PublicOrigin = previousOrigin
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if h.publicURLs != nil {
		h.publicURLs.SetPublicOrigin(value)
	}
	if h.audit != nil && previousOrigin != value {
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": []string{"server.public_origin"}}, true)
	}
	_ = apierror.SendOK(w, urlSettingsAPIView(h))
}

func urlSettingsAPIView(h *Handler) map[string]any {
	detected := domain.NormalizeList(config.Domain())
	if h.publicURLs != nil {
		detected = append(detected, h.publicURLs.LearnedHosts()...)
	}
	return map[string]any{
		"settings": map[string]any{
			"server": map[string]any{"public_origin": h.config.Server.PublicOrigin},
		},
		"detected_domains":  detected,
		"inferred_wildcard": inferredURLWildcard(h.publicURLs),
	}
}

func inferredURLWildcard(resolver interface {
	WildcardDomain() string
}) string {
	if resolver == nil {
		return ""
	}
	return resolver.WildcardDomain()
}

func urlSettingsValidationError(w http.ResponseWriter, key string) {
	_ = apierror.SendError(w, &apierror.Error{
		Code: apierror.CodeValidationFailed, Message: key + " is invalid",
		HTTPStatusCode: http.StatusUnprocessableEntity,
	})
}
