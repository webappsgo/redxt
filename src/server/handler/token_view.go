package handler

import (
	"net/http"
	"strconv"
	"time"
)

const (
	tokenViewCookieName = "redxt_token_view"
	tokenViewTTL        = 2 * time.Minute
)

type tokenViewSecret struct {
	userID    int64
	secret    string
	expiresAt time.Time
}

func (h *Handler) setTokenView(w http.ResponseWriter, r *http.Request, userID, tokenID int64, secret string) {
	expiresAt := time.Now().Add(tokenViewTTL)
	h.tokenViewsMu.Lock()
	for id, view := range h.tokenViews {
		if !time.Now().Before(view.expiresAt) {
			delete(h.tokenViews, id)
		}
	}
	h.tokenViews[tokenID] = tokenViewSecret{userID: userID, secret: secret, expiresAt: expiresAt}
	h.tokenViewsMu.Unlock()
	time.AfterFunc(tokenViewTTL, func() {
		h.tokenViewsMu.Lock()
		if view, ok := h.tokenViews[tokenID]; ok && view.expiresAt.Equal(expiresAt) {
			delete(h.tokenViews, tokenID)
		}
		h.tokenViewsMu.Unlock()
	})
	http.SetCookie(w, &http.Cookie{
		Name:     tokenViewCookieName,
		Value:    strconv.FormatInt(tokenID, 10),
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(tokenViewTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.tokenViewCookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) takeTokenView(w http.ResponseWriter, r *http.Request, userID int64) string {
	cookie, err := r.Cookie(tokenViewCookieName)
	if err != nil {
		return ""
	}
	w.Header().Set("Cache-Control", "no-store")
	h.tokenViewsMu.Lock()
	defer h.tokenViewsMu.Unlock()
	tokenID, err := strconv.ParseInt(cookie.Value, 10, 64)
	if err != nil || tokenID < 1 {
		if r.Method != http.MethodHead {
			clearTokenViewCookie(w, h.tokenViewCookieSecure(r))
		}
		return ""
	}
	view, ok := h.tokenViews[tokenID]
	if !ok || view.userID != userID || !time.Now().Before(view.expiresAt) {
		if r.Method != http.MethodHead {
			clearTokenViewCookie(w, h.tokenViewCookieSecure(r))
		}
		return ""
	}
	if r.Method != http.MethodHead {
		clearTokenViewCookie(w, h.tokenViewCookieSecure(r))
		delete(h.tokenViews, tokenID)
	}
	return view.secret
}

func clearTokenViewCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     tokenViewCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) tokenViewCookieSecure(r *http.Request) bool {
	if h.isHTTPS != nil {
		return h.isHTTPS(r)
	}
	return r.TLS != nil
}
