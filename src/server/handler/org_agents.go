package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

func (h *Handler) apiOrgAgents(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if h.admin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		page, limit, valid := domainListPage(r)
		if !valid || page-1 > int(^uint(0)>>1)/limit {
			badRequest(w)
			return
		}
		items, total, err := h.admin.ListOrgAgentsPage(r.Context(), access.Org.ID, limit, (page-1)*limit)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
	case http.MethodPost:
		if _, err := h.svc.Require(r.Context(), access.Org.ID, c.UserID, user.PermOrgSettings); err != nil {
			sendErr(w, err)
			return
		}
		var input admin.OrgAgentInput
		if _, err := bind(r, &input); err != nil {
			badRequest(w)
			return
		}
		created, err := h.admin.CreateOrgAgent(r.Context(), access.Org.ID, c.UserID, input)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if serverURL := orgAgentConnectionURL(h, r); serverURL != "" {
			slug := r.PathValue("slug")
			created.Command = admin.OrgAgentConnectionCommand(serverURL, created.Token, slug)
			created.PowerShellCommand = admin.OrgAgentPowerShellConnectionCommand(serverURL, created.Token, slug)
		}
		w.WriteHeader(http.StatusCreated)
		sendOK(w, created)
	default:
		w.Header().Set("Allow", "GET, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func orgAgentConnectionURL(h *Handler, r *http.Request) string {
	if h.resolveOrigin == nil || h.config == nil {
		return ""
	}
	scheme, origin := h.resolveOrigin(r)
	if scheme != "https" || !strings.HasPrefix(origin, "https://") {
		return ""
	}
	return strings.TrimSuffix(origin, "/") + strings.TrimSuffix(h.config.Server.BaseURL, "/")
}

func orgAgentCredential(w http.ResponseWriter, r *http.Request, h *Handler) (middleware.AuthInfo, int64, bool) {
	identity, ok := middleware.AuthFromContext(r.Context())
	if !ok || !identity.IsToken() || identity.TokenOwnerType != "org" || identity.TokenScope != "agent" || identity.TokenID < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return middleware.AuthInfo{}, 0, false
	}
	orgID, err := h.svc.OrgIDBySlug(r.Context(), r.PathValue("slug"))
	if err != nil || strconv.FormatInt(orgID, 10) != identity.Subject {
		notFound(w)
		return middleware.AuthInfo{}, 0, false
	}
	if h.admin == nil || h.config == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return middleware.AuthInfo{}, 0, false
	}
	return identity, orgID, true
}

func (h *Handler) apiOrgAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	identity, orgID, ok := orgAgentCredential(w, r, h)
	if !ok {
		return
	}
	var input admin.AgentHeartbeat
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	agent, err := h.admin.HeartbeatOrgAgent(r.Context(), orgID, identity.TokenID, input, ip)
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"agent_id": agent.ID, "status": agent.Status, "last_seen_at": agent.LastSeenAt})
}

func (h *Handler) apiOrgAgentReport(w http.ResponseWriter, r *http.Request) {
	identity, orgID, ok := orgAgentCredential(w, r, h)
	if !ok {
		return
	}
	var input struct {
		Samples []admin.AgentMetric `json:"samples"`
	}
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	ip := ""
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	if err := h.admin.ReportOrgAgent(r.Context(), orgID, identity.TokenID, input.Samples, ip); err != nil {
		sendOrgAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"accepted": len(input.Samples)})
}

func (h *Handler) apiOrgAgentPolicy(w http.ResponseWriter, r *http.Request) {
	identity, orgID, ok := orgAgentCredential(w, r, h)
	if !ok {
		return
	}
	after := uint64(0)
	if values, exists := r.URL.Query()["after_seq"]; exists {
		if len(values) != 1 {
			badRequest(w)
			return
		}
		parsed, err := strconv.ParseUint(values[0], 10, 64)
		if err != nil || parsed > uint64(^uint64(0)>>1) {
			badRequest(w)
			return
		}
		after = parsed
	}
	stored, err := h.admin.OrgAgentInstructions(r.Context(), orgID, identity.TokenID, after, h.config.Server.Agents.SigningKey)
	if errors.Is(err, admin.ErrAgentNotFound) {
		notFound(w)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	instructions := make([]json.RawMessage, len(stored))
	for i, envelope := range stored {
		instructions[i] = json.RawMessage(envelope)
	}
	publicKey, kid, err := security.AgentSigningPublicKey(h.config.Server.Agents.SigningKey)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Redxt-Agent-Signing-Key-ID", kid)
	w.Header().Set("X-Redxt-Agent-Signing-Public-Key", base64.RawURLEncoding.EncodeToString(publicKey))
	_ = apierror.SendOK(w, instructions)
}

func (h *Handler) apiOrgAgent(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if h.admin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	id := r.PathValue("agent_id")
	if id == "" {
		notFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, err := h.admin.OrgAgentByID(r.Context(), access.Org.ID, id)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		sendOK(w, item)
	case http.MethodPatch:
		if _, err := h.svc.Require(r.Context(), access.Org.ID, c.UserID, user.PermOrgSettings); err != nil {
			sendErr(w, err)
			return
		}
		var input admin.OrgAgentPatch
		if _, err := bind(r, &input); err != nil {
			badRequest(w)
			return
		}
		item, err := h.admin.UpdateOrgAgent(r.Context(), access.Org.ID, c.UserID, id, input)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		sendOK(w, item)
	case http.MethodDelete:
		if _, err := h.svc.Require(r.Context(), access.Org.ID, c.UserID, user.PermOrgSettings); err != nil {
			sendErr(w, err)
			return
		}
		if err := h.admin.RemoveOrgAgent(r.Context(), access.Org.ID, c.UserID, id); err != nil {
			sendOrgAgentError(w, err)
			return
		}
		sendOK(w, map[string]bool{"deleted": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiOrgAgentMetrics(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if h.admin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1000 {
			badRequest(w)
			return
		}
		limit = parsed
	}
	items, err := h.admin.OrgAgentMetrics(r.Context(), access.Org.ID, r.PathValue("agent_id"), limit)
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	sendOK(w, map[string]any{"samples": items})
}

func (h *Handler) apiOrgAgentToken(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if _, err := h.svc.Require(r.Context(), access.Org.ID, c.UserID, user.PermOrgSettings); err != nil {
		sendErr(w, err)
		return
	}
	if h.admin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	token, err := h.admin.RegenerateOrgAgentToken(r.Context(), access.Org.ID, r.PathValue("agent_id"))
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"agent_id": token.AgentID, "token": token.Secret})
}

func sendOrgAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, admin.ErrAgentNotFound):
		notFound(w)
	case errors.Is(err, admin.ErrAgentConflict):
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
	case errors.Is(err, admin.ErrAgentInvalid):
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
	case errors.Is(err, service.ErrForbidden):
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
	default:
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
	}
}
