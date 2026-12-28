package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/service"
)

type activationPageData struct {
	Token string
}

func (h *Handler) webUserActivation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if wantsFrontendJSON(r) {
		if r.Method == http.MethodGet {
			h.apiValidateUserActivation(w, r)
			return
		}
		if r.Method == http.MethodPost {
			h.apiCompleteUserActivation(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	token := r.PathValue("token")
	title := i18n.Translate(h.requestLanguage(w, r), "public.pages.choose_password")
	if r.Method == http.MethodGet {
		if err := h.svc.ValidateUserActivation(r.Context(), token); err != nil {
			http.NotFound(w, r)
			return
		}
		h.render(w, r, http.StatusOK, "activation", title, activationPageData{Token: token})
		return
	}
	if r.Method != http.MethodPost || parseForm(r) != nil {
		http.NotFound(w, r)
		return
	}
	if err := h.svc.CompleteUserActivation(r.Context(), token, r.PostFormValue("password")); err != nil {
		if err == service.ErrNotFound {
			http.NotFound(w, r)
			return
		}
		h.renderErr(w, r, "activation", title, activationPageData{Token: token}, err)
		return
	}
	h.render(w, r, http.StatusOK, "message", title, messageData{
		Body: "Your account is ready. You can now sign in.", LinkURL: "/server/auth/login", LinkText: "Sign in",
	})
}
