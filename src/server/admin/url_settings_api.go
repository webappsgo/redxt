package admin

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

type apiURLSettingsPatch struct {
	Server *struct {
		PublicOrigin *string               `json:"public_origin"`
		URLDetection *apiURLDetectionPatch `json:"url_detection"`
	} `json:"server"`
}

type apiURLDetectionPatch struct {
	Learning     *bool   `json:"learning"`
	MinSamples   *int    `json:"min_samples"`
	SampleWindow *string `json:"sample_window"`
	LogChanges   *bool   `json:"log_changes"`
	LiveReload   *bool   `json:"live_reload"`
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
	if err := decoder.Decode(&patch); err != nil || patch.Server == nil || (patch.Server.PublicOrigin == nil && patch.Server.URLDetection == nil) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	value := h.config.Server.PublicOrigin
	if patch.Server.PublicOrigin != nil {
		value = strings.TrimSpace(*patch.Server.PublicOrigin)
		if value != "" && !config.ValidPublicOrigin(value) {
			urlSettingsValidationError(w, "server.public_origin")
			return
		}
	}
	previousOrigin, previousDetection := h.config.Server.PublicOrigin, h.config.Server.URLDetection
	h.config.Server.PublicOrigin = value
	if patch.Server.URLDetection != nil {
		if key := applyURLDetectionPatch(&h.config.Server.URLDetection, *patch.Server.URLDetection); key != "" {
			h.config.Server.PublicOrigin, h.config.Server.URLDetection = previousOrigin, previousDetection
			urlSettingsValidationError(w, key)
			return
		}
	}
	if err := h.config.Save(); err != nil {
		h.config.Server.PublicOrigin, h.config.Server.URLDetection = previousOrigin, previousDetection
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if h.publicURLs != nil {
		h.publicURLs.SetURLSettings(h.config.Server.PublicOrigin, h.config.Server.URLDetection)
	}
	if h.audit != nil {
		variables := []string{}
		if patch.Server.PublicOrigin != nil {
			variables = append(variables, "server.public_origin")
		}
		if patch.Server.URLDetection != nil {
			if patch.Server.URLDetection.Learning != nil {
				variables = append(variables, "server.url_detection.learning")
			}
			if patch.Server.URLDetection.MinSamples != nil {
				variables = append(variables, "server.url_detection.min_samples")
			}
			if patch.Server.URLDetection.SampleWindow != nil {
				variables = append(variables, "server.url_detection.sample_window")
			}
			if patch.Server.URLDetection.LogChanges != nil {
				variables = append(variables, "server.url_detection.log_changes")
			}
			if patch.Server.URLDetection.LiveReload != nil {
				variables = append(variables, "server.url_detection.live_reload")
			}
		}
		h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": variables}, true)
	}
	_ = apierror.SendOK(w, urlSettingsAPIView(h))
}

func urlSettingsAPIView(h *Handler) map[string]any {
	settings := h.config.Server.URLDetection
	return map[string]any{
		"settings": map[string]any{
			"server": map[string]any{
				"public_origin": h.config.Server.PublicOrigin,
				"url_detection": map[string]any{
					"learning": settings.Learning, "min_samples": settings.MinSamples,
					"sample_window": settings.SampleWindow.String(), "log_changes": settings.LogChanges,
					"live_reload": settings.LiveReload,
				},
			},
		},
		"detected_domains":  learnedURLHosts(h.publicURLs),
		"inferred_wildcard": inferredURLWildcard(h.publicURLs),
	}
}

func learnedURLHosts(resolver interface {
	LearnedHosts() []string
}) []string {
	if resolver == nil {
		return []string{}
	}
	return resolver.LearnedHosts()
}

func inferredURLWildcard(resolver interface {
	WildcardDomain() string
}) string {
	if resolver == nil {
		return ""
	}
	return resolver.WildcardDomain()
}

func applyURLDetectionPatch(settings *config.URLDetection, patch apiURLDetectionPatch) string {
	if patch.Learning == nil && patch.MinSamples == nil && patch.SampleWindow == nil && patch.LogChanges == nil && patch.LiveReload == nil {
		return "server.url_detection"
	}
	if patch.Learning != nil {
		settings.Learning = *patch.Learning
	}
	if patch.MinSamples != nil {
		if *patch.MinSamples < 1 {
			return "server.url_detection.min_samples"
		}
		settings.MinSamples = *patch.MinSamples
	}
	if patch.SampleWindow != nil {
		parsed, err := config.ParseDuration(*patch.SampleWindow)
		if err != nil || parsed <= 0 {
			return "server.url_detection.sample_window"
		}
		settings.SampleWindow = config.Duration(parsed)
	}
	if patch.LogChanges != nil {
		settings.LogChanges = *patch.LogChanges
	}
	if patch.LiveReload != nil {
		settings.LiveReload = *patch.LiveReload
	}
	return ""
}

func urlSettingsValidationError(w http.ResponseWriter, key string) {
	_ = apierror.SendError(w, &apierror.Error{
		Code: apierror.CodeValidationFailed, Message: key + " is invalid",
		HTTPStatusCode: http.StatusUnprocessableEntity,
	})
}
