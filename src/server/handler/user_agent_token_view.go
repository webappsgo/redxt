package handler

import (
	"net/http"
	"strconv"
	"time"
)

const userAgentTokenViewCookieName = "redxt_user_agent_view"
const userAgentTokenViewTTL = 2 * time.Minute

type userAgentTokenViewSecret struct {
	userID    int64
	secret    string
	expiresAt time.Time
}

func (h *Handler) setUserAgentTokenView(w http.ResponseWriter, r *http.Request, userID, tokenID int64, secret string) {
	expiresAt := time.Now().Add(userAgentTokenViewTTL)
	h.userAgentTokenViewsMu.Lock()
	if h.userAgentTokenViews == nil {
		h.userAgentTokenViews = make(map[int64]userAgentTokenViewSecret)
	}
	for id, view := range h.userAgentTokenViews {
		if !time.Now().Before(view.expiresAt) {
			delete(h.userAgentTokenViews, id)
		}
	}
	h.userAgentTokenViews[tokenID] = userAgentTokenViewSecret{userID: userID, secret: secret, expiresAt: expiresAt}
	h.userAgentTokenViewsMu.Unlock()
	time.AfterFunc(userAgentTokenViewTTL, func() {
		h.userAgentTokenViewsMu.Lock()
		if view, ok := h.userAgentTokenViews[tokenID]; ok && view.expiresAt.Equal(expiresAt) {
			delete(h.userAgentTokenViews, tokenID)
		}
		h.userAgentTokenViewsMu.Unlock()
	})
	http.SetCookie(w, &http.Cookie{
		Name:     userAgentTokenViewCookieName,
		Value:    strconv.FormatInt(tokenID, 10),
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(userAgentTokenViewTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.tokenViewCookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) takeUserAgentTokenView(w http.ResponseWriter, r *http.Request, userID int64) string {
	w.Header().Set("Cache-Control", "no-store")
	cookie, err := r.Cookie(userAgentTokenViewCookieName)
	if err != nil {
		return ""
	}
	tokenID, err := strconv.ParseInt(cookie.Value, 10, 64)
	if err != nil || tokenID < 1 {
		if r.Method != http.MethodHead {
			clearUserAgentTokenViewCookie(w, h.tokenViewCookieSecure(r))
		}
		return ""
	}
	h.userAgentTokenViewsMu.Lock()
	defer h.userAgentTokenViewsMu.Unlock()
	view, ok := h.userAgentTokenViews[tokenID]
	if !ok || view.userID != userID || !time.Now().Before(view.expiresAt) {
		if r.Method != http.MethodHead {
			clearUserAgentTokenViewCookie(w, h.tokenViewCookieSecure(r))
		}
		return ""
	}
	if r.Method != http.MethodHead {
		clearUserAgentTokenViewCookie(w, h.tokenViewCookieSecure(r))
		delete(h.userAgentTokenViews, tokenID)
	}
	return view.secret
}

func clearUserAgentTokenViewCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     userAgentTokenViewCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}
