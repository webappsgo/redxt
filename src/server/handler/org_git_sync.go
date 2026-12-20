package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) apiGetOrgGitSync(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	view, err := h.svc.OrgGitSync(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, view)
}

func (h *Handler) apiPatchOrgGitSync(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var input service.OrgGitSyncPatch
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	if input.RemoteURL == nil && input.Branch == nil && input.AuthType == nil &&
		input.CredentialUsername == nil && input.Credential == nil && input.ClearCredential == nil &&
		input.PushOnChange == nil && input.Enabled == nil {
		badRequest(w)
		return
	}
	view, err := h.svc.UpdateOrgGitSync(r.Context(), access.Org.ID, c.UserID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, view)
}

func (h *Handler) apiPushOrgGitSync(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	result, err := h.svc.PushOrgZones(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}
