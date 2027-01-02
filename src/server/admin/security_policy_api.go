package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
)

type apiSecurityPolicyUpdate struct {
	Policy *string `json:"policy"`
}

type apiSecurityPolicyView struct {
	Policy    string `json:"policy"`
	IsDefault bool   `json:"is_default"`
}

func (h *Handler) apiSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writer := http.ResponseWriter(w)
		if r.Method == http.MethodHead {
			writer = securityPolicyHeadWriter{ResponseWriter: w}
		}
		_ = apierror.SendOK(writer, h.securityPolicyAPIView())
	case http.MethodPut:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
		decoder.DisallowUnknownFields()
		var update apiSecurityPolicyUpdate
		if err := decoder.Decode(&update); err != nil || update.Policy == nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		policy := strings.TrimSpace(*update.Policy)
		if len(policy) > 65536 || !utf8.ValidString(policy) || strings.ContainsRune(policy, '\x00') {
			_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "web.security_txt.policy is invalid", HTTPStatusCode: http.StatusUnprocessableEntity})
			return
		}
		previous := h.config.Web.Security.Policy
		h.config.Web.Security.Policy = policy
		if err := h.config.Save(); err != nil {
			h.config.Web.Security.Policy = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditSecurityPolicyUpdate(r.Context(), auth, len(policy))
		_ = apierror.SendOK(w, h.securityPolicyAPIView())
	case http.MethodDelete:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		previous := h.config.Web.Security.Policy
		h.config.Web.Security.Policy = ""
		if err := h.config.Save(); err != nil {
			h.config.Web.Security.Policy = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditSecurityPolicyUpdate(r.Context(), auth, 0)
		_ = apierror.SendOK(w, h.securityPolicyAPIView())
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

type securityPolicyHeadWriter struct {
	http.ResponseWriter
}

func (w securityPolicyHeadWriter) Write(value []byte) (int, error) {
	return len(value), nil
}

func (h *Handler) securityPolicyAPIView() apiSecurityPolicyView {
	return apiSecurityPolicyView{Policy: h.effectiveSecurityPolicy(), IsDefault: strings.TrimSpace(h.config.Web.Security.Policy) == ""}
}

func (h *Handler) auditSecurityPolicyUpdate(ctx context.Context, auth apiTokenAuth, size int) {
	if h.audit == nil && h.auditContext == nil {
		return
	}
	actor := auth.actor
	if !auth.operator {
		if admin, err := h.svc.store.AdminByID(ctx, auth.adminID); err == nil {
			actor = admin.Username
		}
	}
	h.auditAPI(ctx, "config.updated", actor, map[string]any{"variables": []string{"web.security_txt.policy"}, "bytes": size}, true)
}
