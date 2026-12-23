package admin

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
)

type lockedAccountPageEntry struct {
	store.LockedAccount
	LockedUntilDisplay string
	LockedUntilRFC3339 string
}

func (h *Handler) lockedAccountsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	accounts, err := store.New(h.svc.store.db).ListLockedAccounts(r.Context(), time.Now().UTC())
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminlockedaccounts", h.translate(w, r, "admin_security.locked_accounts"), nil, h.translate(w, r, "admin_security.locked_accounts_load_error"))
		return
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	entries := make([]lockedAccountPageEntry, 0, len(accounts))
	for _, account := range accounts {
		view := formatAdminAgentTime(account.LockedUntil, lang, zone, dateFormat, timeFormat)
		entries = append(entries, lockedAccountPageEntry{
			LockedAccount: account, LockedUntilDisplay: view.Display, LockedUntilRFC3339: view.RFC3339,
		})
	}
	h.render(w, r, http.StatusOK, "adminlockedaccounts", h.translate(w, r, "admin_security.locked_accounts"), map[string]any{"Accounts": entries})
}

func (h *Handler) unlockAccountPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_security.invalid_form"), http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, h.translate(w, r, "admin_security.invalid_account_id"), http.StatusBadRequest)
		return
	}
	if err := store.New(h.svc.store.db).UnlockAccount(r.Context(), r.PathValue("kind"), id, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrInvalidAccountKind) {
			h.renderErr(w, r, http.StatusBadRequest, "adminlockedaccounts", h.translate(w, r, "admin_security.locked_accounts"), nil, h.translate(w, r, "admin_security.invalid_account_kind"))
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			h.renderErr(w, r, http.StatusNotFound, "adminlockedaccounts", h.translate(w, r, "admin_security.locked_accounts"), nil, h.translate(w, r, "admin_security.unlock_account_error"))
			return
		}
		h.renderErr(w, r, http.StatusInternalServerError, "adminlockedaccounts", h.translate(w, r, "admin_security.locked_accounts"), nil, h.translate(w, r, "admin_security.unlock_account_error"))
		return
	}
	if h.audit != nil {
		h.audit("security.account_unlocked", admin.Username, map[string]any{"kind": r.PathValue("kind"), "id": id}, true)
	}
	if h.securityEvent != nil {
		h.securityEvent("security.account_unlocked", map[string]any{"kind": r.PathValue("kind"), "id": id, "unlocked_by": "admin_unlock"})
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/locked-accounts?unlocked=1")
}

func (h *Handler) apiLockedAccounts(w http.ResponseWriter, r *http.Request) {
	_, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	page, limit, offset, valid := adminPageParams(r)
	if !valid {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	accounts, total, err := store.New(h.svc.store.db).ListLockedAccountsPage(r.Context(), time.Now().UTC(), limit, offset)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOKWithPagination(w, accounts, adminListPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiUnlockAccount(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !auth.operator && auth.scope != "global" {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	kind := r.PathValue("kind")
	if err := store.New(h.svc.store.db).UnlockAccount(r.Context(), kind, id, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		} else if errors.Is(err, store.ErrInvalidAccountKind) {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		} else {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		}
		return
	}
	actor := "operator"
	if !auth.operator {
		if account, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
			actor = account.Username
		}
	}
	h.auditAPI(r.Context(), "security.account_unlocked", actor, map[string]any{"kind": kind, "id": id}, true)
	if h.securityEvent != nil {
		h.securityEvent("security.account_unlocked", map[string]any{"kind": kind, "id": id, "unlocked_by": "admin_unlock"})
	}
	_ = apierror.SendOK(w, map[string]any{"kind": kind, "id": id, "unlocked": true})
}
