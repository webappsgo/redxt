package admin

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type apiClusterJoinTokenRequest struct {
	Hostname string  `json:"hostname"`
	Label    *string `json:"label"`
}

type apiClusterJoinRequest struct {
	Token    string `json:"token"`
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
}

func (h *Handler) apiClusterJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if h.isHTTPS == nil || !h.isHTTPS(r) {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input apiClusterJoinRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	input.Hostname = strings.ToLower(strings.TrimSpace(input.Hostname))
	if !validClusterJoinHostname(input.Hostname) || len(input.Token) > 1024 || input.Version == "" || len(input.Version) > 128 {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if h.svc.serverDB == nil || h.buildClusterBootstrap == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeClusterNotReady)
		return
	}
	credential := input.Token
	tokenID := ""
	automated := input.Token == ""
	if automated {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		credential = parts[1]
		valid, err := database.VerifyClusterAPIKey(r.Context(), h.svc.serverDB, credential)
		if err != nil {
			slog.Error("cluster API key verification failed during join", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if !valid {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
	} else {
		var err error
		tokenID, err = database.ValidateClusterJoinToken(r.Context(), h.svc.serverDB, credential, input.Hostname)
		if errors.Is(err, database.ErrClusterJoinTokenInvalid) {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		if err != nil {
			slog.Error("cluster join token validation failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	}
	if input.Version != version.Version() {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	if h.svc.serverDB.Driver() != database.DriverPostgres {
		_ = apierror.SendErrorCode(w, apierror.CodeClusterNotReady)
		return
	}
	exists, err := database.ClusterJoinHostnameExists(r.Context(), h.svc.serverDB, input.Hostname)
	if err != nil {
		slog.Error("cluster join hostname lookup failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if exists {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	payload, err := h.buildClusterBootstrap(r.Context(), credential, input.Hostname, tokenID)
	if err != nil {
		slog.Error("cluster bootstrap preparation failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeClusterNotReady)
		return
	}
	if !automated {
		consumedID, err := database.ConsumeClusterJoinToken(r.Context(), h.svc.serverDB, credential, input.Hostname, true)
		if errors.Is(err, database.ErrClusterJoinTokenInvalid) {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		if err != nil || consumedID != tokenID {
			slog.Error("cluster join token consumption failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = apierror.SendOK(w, payload)
}

func (h *Handler) apiClusterJoinTokens(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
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
	var input apiClusterJoinTokenRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	hostname := strings.ToLower(strings.TrimSpace(input.Hostname))
	label := ""
	if input.Label != nil {
		label = strings.TrimSpace(*input.Label)
	}
	if !validClusterJoinHostname(hostname) || input.Label != nil && (label == "" || utf8.RuneCountInString(label) > 80) {
		_ = apierror.SendError(w, &apierror.Error{
			Code: apierror.CodeValidationFailed, Message: "Invalid cluster join hostname or label",
			HTTPStatusCode: http.StatusUnprocessableEntity,
		})
		return
	}
	if h.svc.serverDB == nil || h.svc.serverDB.Driver() != database.DriverPostgres {
		_ = apierror.SendErrorCode(w, apierror.CodeClusterNotReady)
		return
	}
	registered, err := database.ClusterJoinHostnameExists(r.Context(), h.svc.serverDB, hostname)
	if err != nil {
		slog.Error("cluster join hostname lookup failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if registered {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	nodeID := strings.TrimSpace(h.config.Server.Cluster.NodeID)
	if nodeID == "" {
		nodeID, err = database.NodeID(r.Context(), h.svc.serverDB)
		if err != nil {
			slog.Error("cluster join token node identity lookup failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	}
	createdBy := auth.actor
	if createdBy == "" {
		createdBy = "operator"
		if !auth.operator && auth.adminID > 0 {
			if admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
				createdBy = admin.Username
			}
		}
	}
	created, err := database.CreateClusterJoinToken(r.Context(), h.svc.serverDB, hostname, label, createdBy, nodeID)
	if err != nil {
		slog.Error("cluster join token creation failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = apierror.SendOK(w, map[string]any{
		"token": created.Token, "hostname": created.Hostname, "label": created.Label,
		"expires_at": created.ExpiresAt,
	})
}

func validClusterJoinHostname(hostname string) bool {
	if len(hostname) < 1 || len(hostname) > 253 {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-'
			if !valid {
				return false
			}
		}
	}
	return true
}
