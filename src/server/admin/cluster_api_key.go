package admin

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func (h *Handler) apiClusterAPIKey(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodPut:
		var input struct {
			Key string `json:"key"`
		}
		if !decodeClusterAPIKeyRequest(w, r, &input) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if err := database.ReplaceClusterAPIKey(r.Context(), h.svc.serverDB, input.Key); err != nil {
			if errors.Is(err, database.ErrInvalidClusterAPIKey) {
				_ = apierror.SendError(w, &apierror.Error{
					Code: apierror.CodeValidationFailed, HTTPStatusCode: http.StatusUnprocessableEntity,
				})
				return
			}
			slog.Error("cluster API key replacement failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditClusterAPIKey(r, auth, "cluster.api_key_set")
		_ = apierror.SendOK(w, map[string]bool{"saved": true})
	case http.MethodDelete:
		if err := database.RemoveClusterAPIKey(r.Context(), h.svc.serverDB); err != nil {
			slog.Error("cluster API key removal failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditClusterAPIKey(r, auth, "cluster.api_key_removed")
		_ = apierror.SendOK(w, map[string]bool{"removed": true})
	default:
		w.Header().Set("Allow", "PUT, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func decodeClusterAPIKeyRequest(w http.ResponseWriter, r *http.Request, input *struct {
	Key string `json:"key"`
}) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(input) != nil {
		return false
	}
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}

func (h *Handler) auditClusterAPIKey(r *http.Request, auth apiTokenAuth, event string) {
	if h.audit == nil {
		return
	}
	actor := auth.actor
	if actor == "" {
		actor = "operator"
		if !auth.operator && auth.adminID > 0 {
			if admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
				actor = admin.Username
			}
		}
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	h.audit(event, actor, map[string]any{"ip": ip}, true)
}
