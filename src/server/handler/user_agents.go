package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

func (h *Handler) apiUserAgents(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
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
		items, total, err := h.admin.ListUserAgentsPage(r.Context(), c.UserID, limit, (page-1)*limit)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
	case http.MethodPost:
		var input admin.OrgAgentInput
		if _, err := bind(r, &input); err != nil {
			badRequest(w)
			return
		}
		created, err := h.admin.CreateUserAgent(r.Context(), c.UserID, input)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if serverURL := orgAgentConnectionURL(h, r); serverURL != "" {
			created.Command = admin.AgentConnectionCommand(serverURL, created.Token)
			created.PowerShellCommand = admin.AgentPowerShellConnectionCommand(serverURL, created.Token)
		}
		w.WriteHeader(http.StatusCreated)
		sendOK(w, created)
	default:
		w.Header().Set("Allow", "GET, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func userAgentCredential(w http.ResponseWriter, r *http.Request, h *Handler) (middleware.AuthInfo, int64, bool) {
	identity, ok := middleware.AuthFromContext(r.Context())
	if !ok || !identity.IsToken() || identity.TokenOwnerType != "user" || identity.TokenScope != "agent" || identity.TokenID < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return middleware.AuthInfo{}, 0, false
	}
	userID, err := strconv.ParseInt(identity.Subject, 10, 64)
	if err != nil || userID < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return middleware.AuthInfo{}, 0, false
	}
	if h.admin == nil || h.config == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return middleware.AuthInfo{}, 0, false
	}
	return identity, userID, true
}

func (h *Handler) apiRegisterUserAgent(w http.ResponseWriter, r *http.Request) {
	identity, userID, ok := userAgentCredential(w, r, h)
	if !ok {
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
	agent, err := h.admin.RegisterUserAgent(r.Context(), userID, identity.TokenID, input, ip)
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	publicKey, kid, err := security.AgentSigningPublicKey(h.config.Server.Agents.SigningKey)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Redxt-Agent-Signing-Key-ID", kid)
	w.Header().Set("X-Redxt-Agent-Signing-Public-Key", base64.RawURLEncoding.EncodeToString(publicKey))
	_ = apierror.SendOK(w, map[string]any{
		"agent_id": agent.ID, "name": agent.Name, "scope": "user",
		"server_time": time.Now().UTC().Format(time.RFC3339),
		"signing_key": map[string]string{"kid": kid, "public_key": base64.RawURLEncoding.EncodeToString(publicKey)},
	})
}

func userAgentTypes() []swagger.ObjectType {
	names := map[string]string{
		"OrgAgent": "UserAgent", "OrgAgentInput": "UserAgentInput", "OrgAgentPatch": "UserAgentPatch",
		"OrgAgentCreated": "UserAgentCreated", "OrgAgentTokenResponse": "UserAgentTokenResponse",
		"AgentHeartbeatResponse": "UserAgentHeartbeatResponse", "AgentReportResponse": "UserAgentReportResponse",
		"AgentMetricsResponse": "UserAgentMetricsResponse", "AgentInstruction": "UserAgentInstruction",
		"AgentRegistrationResponse": "UserAgentRegistrationResponse",
	}
	var types []swagger.ObjectType
	for _, source := range apiTypes {
		name, ok := names[source.Name]
		if !ok {
			continue
		}
		copy := source
		copy.Name = name
		copy.Description = strings.ReplaceAll(strings.ReplaceAll(copy.Description, "organization", "user"), "organization-owned", "user-owned")
		copy.Fields = append([]swagger.Field(nil), source.Fields...)
		for i := range copy.Fields {
			if copy.Fields[i].Ref == "OrgAgent" {
				copy.Fields[i].Ref = "UserAgent"
			}
		}
		if source.Name == "OrgAgentCreated" {
			for i := range copy.Fields {
				copy.Fields[i].Description = strings.ReplaceAll(copy.Fields[i].Description, "Org-scoped", "User-scoped")
				copy.Fields[i].Description = strings.ReplaceAll(copy.Fields[i].Description, "organization slug", "user scope")
			}
		}
		types = append(types, copy)
	}
	types = append(types, swagger.ObjectType{
		Name: "AgentReportInput", Description: "A bounded batch of agent metric samples.", Input: true,
		Fields: []swagger.Field{{Name: "samples", Kind: swagger.KindJSON, List: true, Required: true, Description: "One to 1000 metric samples in chronological order."}},
	})
	return types
}

func userAgentRoutes() []apiRoute {
	return []apiRoute{
		{op: swagger.Operation{ID: "users.agents.list", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/agents", Tag: "users", Auth: swagger.AuthBearer, Summary: "List personal agents", Description: "Lists agents owned by the authenticated user using standard page/limit pagination.", Params: []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "UserAgent", ResponseList: true, Paginated: true}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgents }},
		{op: swagger.Operation{ID: "users.agents.create", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/agents", Tag: "users", Auth: swagger.AuthBearer, Summary: "Enroll a personal agent", Description: "Creates a user-scoped agent credential, shown once.", RequestType: "UserAgentInput", ResponseKind: swagger.KindObject, ResponseType: "UserAgentCreated"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgents }},
		{op: swagger.Operation{ID: "users.agents.register", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/agents/register", Tag: "users", Auth: swagger.AuthBearer, Summary: "Register personal agent", Description: "Consumes the matching pending user-owned agent credential once and returns the server signing key.", RequestType: "AgentRegistrationInput", ResponseKind: swagger.KindObject, ResponseType: "AgentRegistrationResponse"}, handler: func(h *Handler) http.HandlerFunc { return h.apiRegisterUserAgent }},
		{op: swagger.Operation{ID: "users.agents.heartbeat", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/agents/heartbeat", Tag: "users", Auth: swagger.AuthBearer, Summary: "Report personal agent liveness", Description: "Updates liveness for the personal agent authenticated by its own credential.", RequestType: "AgentHeartbeatInput", ResponseKind: swagger.KindObject, ResponseType: "UserAgentHeartbeatResponse"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgentHeartbeat }},
		{op: swagger.Operation{ID: "users.agents.report", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/agents/report", Tag: "users", Auth: swagger.AuthBearer, Summary: "Submit personal agent metrics", Description: "Stores metrics only for the personal agent authenticated by its own credential.", RequestType: "AgentReportInput", ResponseKind: swagger.KindObject, ResponseType: "UserAgentReportResponse"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgentReport }},
		{op: swagger.Operation{ID: "users.agents.policy", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/agents/policy", Tag: "users", Auth: swagger.AuthBearer, Summary: "Poll personal agent instructions", Description: "Returns signed instructions after the requested sequence for the authenticated agent.", Params: []swagger.Param{{Name: "after_seq", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Return instructions after this sequence."}}, ResponseKind: swagger.KindObject, ResponseType: "UserAgentInstruction", ResponseList: true}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgentPolicy }},
		{op: swagger.Operation{ID: "users.agents.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/agents/{agent_id}", Tag: "users", Auth: swagger.AuthBearer, Summary: "Read personal agent", Description: "Reads health and assignments for an agent owned by the authenticated user.", Params: []swagger.Param{{Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "UserAgent"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgent }},
		{op: swagger.Operation{ID: "users.agents.metrics", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/agents/{agent_id}/metrics", Tag: "users", Auth: swagger.AuthBearer, Summary: "Read personal agent metrics", Description: "Returns bounded metric history for an agent owned by the authenticated user.", Params: []swagger.Param{{Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Maximum number of samples (1-1000)."}}, ResponseKind: swagger.KindObject, ResponseType: "UserAgentMetricsResponse"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgentMetrics }},
		{op: swagger.Operation{ID: "users.agents.token.rotate", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/agents/{agent_id}/token", Tag: "users", Auth: swagger.AuthBearer, Summary: "Rotate personal agent credential", Description: "Revokes the current agent credential and returns its replacement once.", Params: []swagger.Param{{Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "UserAgentTokenResponse"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgentToken }},
		{op: swagger.Operation{ID: "users.agents.update", Method: http.MethodPatch, Scope: swagger.ScopeAPI, Path: "/users/agents/{agent_id}", Tag: "users", Auth: swagger.AuthBearer, Summary: "Update personal agent assignments", Description: "Changes agent name, tags, and personal-organization zone and policy assignments.", RequestType: "UserAgentPatch", Params: []swagger.Param{{Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "UserAgent"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgent }},
		{op: swagger.Operation{ID: "users.agents.delete", Method: http.MethodDelete, Scope: swagger.ScopeAPI, Path: "/users/agents/{agent_id}", Tag: "users", Auth: swagger.AuthBearer, Summary: "Revoke personal agent", Description: "Removes the user-scoped agent enrollment and credential.", Params: []swagger.Param{{Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"}, handler: func(h *Handler) http.HandlerFunc { return h.apiUserAgent }},
	}
}

func (h *Handler) apiUserAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	identity, userID, ok := userAgentCredential(w, r, h)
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
	agent, err := h.admin.HeartbeatUserAgent(r.Context(), userID, identity.TokenID, input, ip)
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"agent_id": agent.ID, "status": agent.Status, "last_seen_at": agent.LastSeenAt})
}

func (h *Handler) apiUserAgentReport(w http.ResponseWriter, r *http.Request) {
	identity, userID, ok := userAgentCredential(w, r, h)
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
	if err := h.admin.ReportUserAgent(r.Context(), userID, identity.TokenID, input.Samples, ip); err != nil {
		sendOrgAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"accepted": len(input.Samples)})
}

func (h *Handler) apiUserAgentPolicy(w http.ResponseWriter, r *http.Request) {
	identity, userID, ok := userAgentCredential(w, r, h)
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
	stored, err := h.admin.UserAgentInstructions(r.Context(), userID, identity.TokenID, after, h.config.Server.Agents.SigningKey)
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

func (h *Handler) apiUserAgent(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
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
		item, err := h.admin.UserAgentByID(r.Context(), c.UserID, id)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		sendOK(w, item)
	case http.MethodPatch:
		var input admin.OrgAgentPatch
		if _, err := bind(r, &input); err != nil {
			badRequest(w)
			return
		}
		item, err := h.admin.UpdateUserAgent(r.Context(), c.UserID, id, input)
		if err != nil {
			sendOrgAgentError(w, err)
			return
		}
		sendOK(w, item)
	case http.MethodDelete:
		if err := h.admin.RemoveUserAgent(r.Context(), c.UserID, id); err != nil {
			sendOrgAgentError(w, err)
			return
		}
		sendOK(w, map[string]bool{"deleted": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiUserAgentMetrics(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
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
	items, err := h.admin.UserAgentMetrics(r.Context(), c.UserID, r.PathValue("agent_id"), limit)
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	sendOK(w, map[string]any{"samples": items})
}

func (h *Handler) apiUserAgentToken(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if h.admin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	token, err := h.admin.RegenerateUserAgentToken(r.Context(), c.UserID, r.PathValue("agent_id"))
	if err != nil {
		sendOrgAgentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"agent_id": token.AgentID, "token": token.Secret})
}
