package handler

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func (h *Handler) apiRegisterOrgAgent(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.AuthFromContext(r.Context())
	if !ok || !identity.IsToken() || identity.TokenOwnerType != "org" || identity.TokenScope != "agent" || identity.TokenID < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	orgID, err := h.svc.OrgIDBySlug(r.Context(), r.PathValue("slug"))
	if err != nil || strconv.FormatInt(orgID, 10) != identity.Subject {
		notFound(w)
		return
	}
	if h.admin == nil || h.config == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	var input admin.AgentRegistration
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	agent, err := h.admin.RegisterOrgAgent(r.Context(), orgID, identity.TokenID, input, ip)
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	publicKey, keyID, err := security.AgentSigningPublicKey(h.config.Server.Agents.SigningKey)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = apierror.SendOK(w, map[string]any{
		"agent_id":    agent.ID,
		"name":        agent.Name,
		"scope":       "org",
		"server_time": time.Now().UTC().Format(time.RFC3339),
		"signing_key": map[string]string{
			"kid":        keyID,
			"public_key": base64.RawURLEncoding.EncodeToString(publicKey),
		},
	})
}
