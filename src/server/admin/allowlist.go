package admin

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type allowlistView struct {
	ID string `json:"id"`
	config.AllowlistEntry
}

func (h *Handler) apiAllowlist(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.PathValue("id") != "" && r.Method != http.MethodDelete {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.PathValue("check") != "" {
			ip := r.PathValue("ip")
			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.Zone() != "" {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				return
			}
			if h.allowlistLookup == nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			entry := h.allowlistLookup.Match(ip)
			_ = apierror.SendOK(w, map[string]any{"ip": ip, "allowlisted": entry != nil, "entry": entry})
			return
		}
		entries, err := h.listAllowlistEntries(r)
		if err != nil {
			slogAllowlistError("list", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		views := make([]allowlistView, 0, len(entries))
		for _, entry := range entries {
			views = append(views, allowlistView{
				ID: base64.RawURLEncoding.EncodeToString([]byte(entry.CIDR)), AllowlistEntry: entry,
			})
		}
		_ = apierror.SendOK(w, map[string]any{"entries": views})
	case http.MethodPost:
		if !h.allowlistWriteAllowed(w, auth) {
			return
		}
		h.apiAddAllowlistEntry(w, r, auth)
	case http.MethodDelete:
		if !h.allowlistWriteAllowed(w, auth) {
			return
		}
		h.apiDeleteAllowlistEntry(w, r, auth)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) allowlistWriteAllowed(w http.ResponseWriter, auth apiTokenAuth) bool {
	if auth.actor == "cluster_api_key" || !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return false
	}
	return true
}

func (h *Handler) apiAddAllowlistEntry(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if h.securityDB == nil || h.allowlistLookup == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input struct {
		CIDR        string `json:"cidr"`
		Description string `json:"description"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	cidr, err := config.NormalizeAllowlistCIDR(input.CIDR)
	if err != nil || allowlistCIDRTooBroad(cidr) {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	input.Description = strings.TrimSpace(input.Description)
	if input.Description == "" {
		input.Description = "(no description)"
	}
	h.allowlistMu.Lock()
	defer h.allowlistMu.Unlock()
	entries, err := h.listAllowlistEntries(r)
	if err != nil {
		slogAllowlistError("check duplicates", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	for _, entry := range entries {
		if entry.CIDR == cidr {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
			return
		}
	}
	actor, ok := h.allowlistActor(w, r, auth)
	if !ok {
		return
	}
	now := time.Now().UTC()
	if _, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
		`INSERT INTO allowlist_entries (cidr, description, added_by, added_at) VALUES (?, ?, ?, ?)`,
		cidr, input.Description, actor, database.FormatTime(now)); err != nil {
		slogAllowlistError("add", err)
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
			return
		}
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if err := h.reloadAllowlist(r); err != nil {
		slogAllowlistError("reload after add", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	entry := config.AllowlistEntry{CIDR: cidr, Description: input.Description, AddedAt: now, AddedBy: actor}
	h.auditAPI(r.Context(), "security.ip_allowlisted", actor, map[string]any{
		"cidr": cidr, "description": input.Description, "added_by": actor,
	}, true)
	w.WriteHeader(http.StatusCreated)
	_ = apierror.SendOK(w, allowlistView{ID: base64.RawURLEncoding.EncodeToString([]byte(cidr)), AllowlistEntry: entry})
}

func (h *Handler) apiDeleteAllowlistEntry(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if h.securityDB == nil || h.allowlistLookup == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	cidr, err := config.NormalizeAllowlistCIDR(string(decoded))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	h.allowlistMu.Lock()
	defer h.allowlistMu.Unlock()
	actor, ok := h.allowlistActor(w, r, auth)
	if !ok {
		return
	}
	index := -1
	for i, entry := range h.config.Server.Security.Allowlist {
		if entry.CIDR == cidr {
			index = i
			break
		}
	}
	if index >= 0 {
		previous := append([]config.AllowlistEntry(nil), h.config.Server.Security.Allowlist...)
		h.config.Server.Security.Allowlist = append(h.config.Server.Security.Allowlist[:index], h.config.Server.Security.Allowlist[index+1:]...)
		if err := h.config.Save(); err != nil {
			h.config.Server.Security.Allowlist = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	} else {
		result, err := database.ExecContext(r.Context(), h.securityDB, database.TimeoutWrite,
			`DELETE FROM allowlist_entries WHERE cidr = ?`, cidr)
		if err != nil {
			slogAllowlistError("remove", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
	}
	if err := h.reloadAllowlist(r); err != nil {
		slogAllowlistError("reload after remove", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "security.ip_allowlist_removed", actor, map[string]any{
		"cidr": cidr, "removed_by": actor,
	}, true)
	_ = apierror.SendOK(w, map[string]any{"deleted": true})
}

func (h *Handler) allowlistActor(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) (string, bool) {
	if auth.operator {
		return "operator", true
	}
	admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return "", false
	}
	return admin.Username, true
}

func (h *Handler) listAllowlistEntries(r *http.Request) ([]config.AllowlistEntry, error) {
	entries := append([]config.AllowlistEntry(nil), h.config.Server.Security.Allowlist...)
	if h.securityDB == nil {
		return entries, nil
	}
	rows, cancel, err := database.QueryContext(r.Context(), h.securityDB, database.TimeoutSimple,
		`SELECT cidr, description, added_by, added_at FROM allowlist_entries ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		seen[entry.CIDR] = struct{}{}
	}
	for rows.Next() {
		var entry config.AllowlistEntry
		var addedAt any
		if err := rows.Scan(&entry.CIDR, &entry.Description, &entry.AddedBy, &addedAt); err != nil {
			return nil, err
		}
		entry.AddedAt = database.ScanTime(addedAt)
		if _, exists := seen[entry.CIDR]; exists {
			continue
		}
		seen[entry.CIDR] = struct{}{}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (h *Handler) reloadAllowlist(r *http.Request) error {
	entries, err := h.listAllowlistEntries(r)
	if err != nil {
		return err
	}
	return h.allowlistLookup.Load(entries)
}

func allowlistCIDRTooBroad(cidr string) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return true
	}
	return prefix.Addr().Is4() && prefix.Bits() <= 7 || prefix.Addr().Is6() && prefix.Bits() <= 15
}

func slogAllowlistError(action string, err error) {
	slog.Error("admin allowlist operation failed", "action", action, "error", err)
}
