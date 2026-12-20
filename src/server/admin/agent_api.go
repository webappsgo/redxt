package admin

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

func (h *Handler) apiAgents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
			return
		}
		agents, err := h.svc.ListAdminAgents(r.Context())
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, map[string]any{"agents": agents})
	case http.MethodPost:
		auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
		if !ok {
			return
		}
		if !auth.operator && auth.scope == string(security.ScopeRead) {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		var input struct {
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		}
		if !decodeAgentJSON(w, r, &input) {
			return
		}
		ownerID := auth.adminID
		if auth.operator {
			primary, err := h.svc.store.PrimaryAdmin(r.Context())
			if err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			ownerID = primary.ID
		}
		created, err := h.svc.CreateAgentToken(r.Context(), ownerID, input.Name, input.Tags)
		if err != nil {
			writeAgentError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.auditAgentEvent(r.Context(), "agent.token.created", auth, map[string]any{
			"token_id": created.ID, "token_prefix": security.TokenPrefixDisplay(created.Secret),
			"agent_name": created.Name, "expires_at": created.Expires,
		})
		_ = apierror.SendOK(w, map[string]any{
			"id": created.ID, "agent_id": created.AgentID, "name": created.Name, "tags": input.Tags, "token": created.Secret,
			"expires_at": created.Expires, "scope": string(security.ScopeAgent),
		})
	default:
		w.Header().Set("Allow", "GET, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

type adminAgentCredential struct {
	TokenID    int64
	OwnerID    int64
	AgentID    sql.NullString
	Registered bool
}

func (h *Handler) authorizeAdminAgent(w http.ResponseWriter, r *http.Request) (adminAgentCredential, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return h.rejectAdminAgentToken(w)
	}
	info, err := security.ParseToken(parts[1])
	if err != nil || info.OwnerType != security.OwnerAdmin {
		return h.rejectAdminAgentToken(w)
	}
	var credential adminAgentCredential
	var revoked, expires any
	err = database.QueryRowContext(r.Context(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&credential.TokenID, &credential.OwnerID, &credential.AgentID, &revoked, &expires)
		},
		`SELECT id, owner_id, agent_id, revoked_at, expires_at FROM tokens
		 WHERE owner_type = ? AND scope = ? AND token_hash = ?`,
		string(security.OwnerAdmin), string(security.ScopeAgent), security.HashToken(parts[1]))
	if err != nil || !database.ScanTime(revoked).IsZero() {
		return h.rejectAdminAgentToken(w)
	}
	if until := database.ScanTime(expires); !until.IsZero() && !time.Now().Before(until) {
		return h.rejectAdminAgentToken(w)
	}
	admin, err := h.svc.store.AdminByID(r.Context(), credential.OwnerID)
	if err != nil || admin.Disabled {
		return h.rejectAdminAgentToken(w)
	}
	if credential.AgentID.Valid {
		var connected any
		if err := database.QueryRowContext(r.Context(), h.svc.serverDB, database.TimeoutSimple,
			func(row *sql.Row) error { return row.Scan(&connected) },
			`SELECT connected_at FROM agents WHERE id = ? AND token_id = ?`, credential.AgentID.String, credential.TokenID); err == nil {
			credential.Registered = !database.ScanTime(connected).IsZero()
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if _, err := database.ExecContext(r.Context(), h.svc.store.db, database.TimeoutWrite,
			`UPDATE tokens SET last_used_at = ? WHERE id = ?`, database.FormatTime(time.Now().UTC()), credential.TokenID); err != nil {
			return h.rejectAdminAgentToken(w)
		}
	}
	return credential, true
}

func (h *Handler) rejectAdminAgentToken(w http.ResponseWriter) (adminAgentCredential, bool) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q, error="invalid_token"`, paths.ProjectName()))
	_ = apierror.SendErrorCode(w, apierror.CodeTokenInvalid)
	return adminAgentCredential{}, false
}

func (h *Handler) apiRegisterAdminAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	credential, ok := h.authorizeAdminAgent(w, r)
	if !ok {
		return
	}
	if credential.Registered {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	var input AgentRegistration
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	agent, err := h.svc.RegisterAdminAgent(r.Context(), credential.TokenID, input, h.agentClientIP(r))
	if err != nil {
		writeAgentError(w, err)
		return
	}
	publicKey, kid, err := security.AgentSigningPublicKey(h.config.Server.Agents.SigningKey)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.auditAPI(r.Context(), "agent.connected", fmt.Sprint(credential.OwnerID), map[string]any{
		"agent_id": agent.ID, "agent_name": agent.Name, "scope": "admin",
	}, true)
	_ = apierror.SendOK(w, map[string]any{
		"agent_id": agent.ID, "name": agent.Name, "scope": "admin",
		"server_time": time.Now().UTC().Format(time.RFC3339),
		"signing_key": map[string]string{"kid": kid, "public_key": base64.RawURLEncoding.EncodeToString(publicKey)},
	})
}

func (h *Handler) apiHeartbeatAdminAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	credential, ok := h.authorizeAdminAgent(w, r)
	if !ok {
		return
	}
	if !credential.Registered {
		h.rejectAdminAgentToken(w)
		return
	}
	var input AgentHeartbeat
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	agent, err := h.svc.HeartbeatAdminAgent(r.Context(), credential.TokenID, input, h.agentClientIP(r))
	if err != nil {
		writeAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"agent_id": agent.ID, "status": agent.Status, "last_seen_at": agent.LastSeenAt})
}

// apiAgentPolicy returns signed instructions after the requested sequence.
func (h *Handler) apiAgentPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	credential, ok := h.authorizeAdminAgent(w, r)
	if !ok {
		return
	}
	if !credential.Registered {
		h.rejectAdminAgentToken(w)
		return
	}
	if !credential.AgentID.Valid {
		h.rejectAdminAgentToken(w)
		return
	}
	afterSequence := uint64(0)
	if values, exists := r.URL.Query()["after_seq"]; exists {
		if len(values) != 1 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		parsed, err := strconv.ParseUint(values[0], 10, 64)
		if err != nil || int64(parsed) < 0 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		afterSequence = parsed
	}
	if err := h.svc.SyncAdminAgentDNSZonePolicy(r.Context(), credential.AgentID.String, h.config.Server.Agents.SigningKey); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	stored, err := database.ReadAgentInstructions(r.Context(), h.svc.serverDB, credential.AgentID.String, afterSequence)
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

func (h *Handler) apiReportAdminAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	credential, ok := h.authorizeAdminAgent(w, r)
	if !ok {
		return
	}
	if !credential.Registered {
		h.rejectAdminAgentToken(w)
		return
	}
	var input struct {
		Samples []AgentMetric `json:"samples"`
	}
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	if err := h.svc.ReportAdminAgent(r.Context(), credential.TokenID, input.Samples, h.agentClientIP(r)); err != nil {
		writeAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"accepted": len(input.Samples)})
}

func (h *Handler) apiAgent(w http.ResponseWriter, r *http.Request) {
	operatorHash := security.HashToken(h.config.Server.Token)
	auth, ok := h.authorizeAdminAPI(w, r, operatorHash)
	if !ok {
		return
	}
	name := r.PathValue("agent_id")
	switch r.Method {
	case http.MethodGet:
		agent, err := h.svc.AgentByName(r.Context(), name)
		if err != nil {
			writeAgentError(w, err)
			return
		}
		_ = apierror.SendOK(w, map[string]any{"agent": agent})
	case http.MethodPatch:
		if !auth.operator && auth.scope == string(security.ScopeRead) {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		var input struct {
			Name *string   `json:"name"`
			Tags *[]string `json:"tags"`
		}
		if !decodeAgentJSON(w, r, &input) {
			return
		}
		if input.Name == nil && input.Tags == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		current, err := h.svc.AgentByName(r.Context(), name)
		if err != nil {
			writeAgentError(w, err)
			return
		}
		name, tags := current.Name, current.Tags
		if input.Name != nil {
			name = *input.Name
		}
		if input.Tags != nil {
			tags = *input.Tags
		}
		updated, err := h.svc.UpdateAdminAgent(r.Context(), current.ID, name, tags)
		if err != nil {
			writeAgentError(w, err)
			return
		}
		h.auditAgentEvent(r.Context(), "agent.updated", auth, map[string]any{"agent_id": updated.ID, "agent_name": updated.Name})
		_ = apierror.SendOK(w, map[string]any{"agent": updated})
	case http.MethodDelete:
		if !auth.operator && auth.scope == string(security.ScopeRead) {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		current, err := h.svc.AgentByName(r.Context(), name)
		if err != nil {
			writeAgentError(w, err)
			return
		}
		if err := h.svc.RemoveAdminAgent(r.Context(), current.ID); err != nil {
			writeAgentError(w, err)
			return
		}
		h.auditAgentEvent(r.Context(), "agent.removed", auth, map[string]any{"agent_id": current.ID, "agent_name": current.Name})
		_ = apierror.SendOK(w, map[string]any{"removed": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiAgentToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !auth.operator && auth.scope == string(security.ScopeRead) {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	current, err := h.svc.AgentByName(r.Context(), r.PathValue("agent_id"))
	if err != nil {
		writeAgentError(w, err)
		return
	}
	created, err := h.svc.RegenerateAdminAgentToken(r.Context(), current.ID)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.auditAgentEvent(r.Context(), "agent.token.regenerated", auth, map[string]any{"agent_id": created.AgentID, "token_prefix": security.TokenPrefixDisplay(created.Secret)})
	_ = apierror.SendOK(w, map[string]any{"agent_id": created.AgentID, "token": created.Secret, "scope": string(security.ScopeAgent)})
}

func (h *Handler) apiAgentMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1000 {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		limit = parsed
	}
	current, err := h.svc.AgentByName(r.Context(), r.PathValue("agent_id"))
	if err != nil {
		writeAgentError(w, err)
		return
	}
	metrics, err := h.svc.AdminAgentMetrics(r.Context(), current.ID, limit)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"samples": metrics})
}

func (h *Handler) agentClientIP(r *http.Request) string {
	if h.clientIP != nil {
		return h.clientIP(r)
	}
	return r.RemoteAddr
}

func (h *Handler) auditAgentEvent(ctx context.Context, event string, auth apiTokenAuth, details map[string]any) {
	if h.audit == nil && h.auditContext == nil {
		return
	}
	actor := "operator"
	if !auth.operator {
		admin, err := h.svc.store.AdminByID(ctx, auth.adminID)
		if err == nil {
			actor = admin.Username
		}
	}
	h.auditAPI(ctx, event, actor, details, true)
}

func decodeAgentJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	return true
}

func writeAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAgentInvalid):
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
	case errors.Is(err, ErrAgentConflict):
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
	case errors.Is(err, ErrAgentNotFound):
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	default:
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
	}
}
