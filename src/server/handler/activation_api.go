package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) apiValidateUserActivation(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.ValidateUserActivation(r.Context(), r.PathValue("token")); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidActivation)
		return
	}
	sendOK(w, map[string]bool{"valid": true})
}

func (h *Handler) apiCompleteUserActivation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Password = r.PostFormValue("password")
	}
	err = h.svc.CompleteUserActivation(r.Context(), r.PathValue("token"), body.Password)
	if err != nil {
		if err == service.ErrNotFound {
			_ = apierror.SendErrorCode(w, apierror.CodeInvalidActivation)
			return
		}
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"activated": true})
}
