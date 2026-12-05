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

func (h *Handler) lockedAccountsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	accounts, err := store.New(h.svc.store.db).ListLockedAccounts(r.Context(), time.Now().UTC())
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminlockedaccounts", "Locked accounts", nil, "Could not load locked accounts")
		return
	}
	h.render(w, r, http.StatusOK, "adminlockedaccounts", "Locked accounts", map[string]any{"Accounts": accounts})
}

func (h *Handler) unlockAccountPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "Invalid account id", http.StatusBadRequest)
		return
	}
	if err := store.New(h.svc.store.db).UnlockAccount(r.Context(), r.PathValue("kind"), id, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrInvalidAccountKind) {
			h.renderErr(w, r, http.StatusBadRequest, "adminlockedaccounts", "Locked accounts", nil, "Invalid account kind")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			h.renderErr(w, r, http.StatusNotFound, "adminlockedaccounts", "Locked accounts", nil, "Could not unlock account")
			return
		}
		h.renderErr(w, r, http.StatusInternalServerError, "adminlockedaccounts", "Locked accounts", nil, "Could not unlock account")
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
	accounts, err := store.New(h.svc.store.db).ListLockedAccounts(r.Context(), time.Now().UTC())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, accounts)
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
	actor := ""
	if !auth.operator {
		if account, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
			actor = account.Username
		}
	}
	if h.audit != nil {
		h.audit("security.account_unlocked", actor, map[string]any{"kind": kind, "id": id}, true)
	}
	if h.securityEvent != nil {
		h.securityEvent("security.account_unlocked", map[string]any{"kind": kind, "id": id, "unlocked_by": "admin_unlock"})
	}
	_ = apierror.SendOK(w, map[string]any{"kind": kind, "id": id, "unlocked": true})
}
