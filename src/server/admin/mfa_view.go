package admin

import (
	"net/http"
	"strconv"
	"time"
)

const (
	adminRecoveryViewCookie = "redxt_admin_recovery_view"
	adminRecoveryViewTTL    = 2 * time.Minute
)

type adminRecoveryView struct {
	keys      []string
	expiresAt time.Time
}

func (h *Handler) setAdminRecoveryView(w http.ResponseWriter, r *http.Request, adminID int64, keys []string) {
	expiresAt := time.Now().Add(adminRecoveryViewTTL)
	h.recoveryViewsMu.Lock()
	for id, view := range h.recoveryViews {
		if !time.Now().Before(view.expiresAt) {
			delete(h.recoveryViews, id)
		}
	}
	h.recoveryViews[adminID] = adminRecoveryView{
		keys:      append([]string(nil), keys...),
		expiresAt: expiresAt,
	}
	h.recoveryViewsMu.Unlock()
	time.AfterFunc(adminRecoveryViewTTL, func() {
		h.recoveryViewsMu.Lock()
		if view, ok := h.recoveryViews[adminID]; ok && view.expiresAt.Equal(expiresAt) {
			delete(h.recoveryViews, adminID)
		}
		h.recoveryViewsMu.Unlock()
	})
	http.SetCookie(w, &http.Cookie{
		Name:     adminRecoveryViewCookie,
		Value:    strconv.FormatInt(adminID, 10),
		Path:     h.config.AdminBasePath(),
		Expires:  expiresAt,
		MaxAge:   int(adminRecoveryViewTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.adminRecoveryCookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) takeAdminRecoveryView(w http.ResponseWriter, r *http.Request, adminID int64) []string {
	cookie, err := r.Cookie(adminRecoveryViewCookie)
	if err != nil {
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")
	cookieAdminID, err := strconv.ParseInt(cookie.Value, 10, 64)
	if err != nil || cookieAdminID != adminID {
		if r.Method != http.MethodHead {
			h.clearAdminRecoveryViewCookie(w, r)
		}
		return nil
	}
	h.recoveryViewsMu.Lock()
	defer h.recoveryViewsMu.Unlock()
	view, ok := h.recoveryViews[adminID]
	if !ok || !time.Now().Before(view.expiresAt) {
		if r.Method != http.MethodHead {
			h.clearAdminRecoveryViewCookie(w, r)
		}
		return nil
	}
	if r.Method != http.MethodHead {
		h.clearAdminRecoveryViewCookie(w, r)
		delete(h.recoveryViews, adminID)
	}
	return append([]string(nil), view.keys...)
}

func (h *Handler) clearAdminRecoveryViewCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     adminRecoveryViewCookie,
		Value:    "",
		Path:     h.config.AdminBasePath(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.adminRecoveryCookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) adminRecoveryCookieSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return h.isHTTPS != nil && h.isHTTPS(r)
}
