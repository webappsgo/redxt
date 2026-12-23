package handler

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

type sig0IdentityInput struct {
	KeyRR     string              `json:"key_rr"`
	Grants    []service.TSIGGrant `json:"grants"`
	ExpiresAt *time.Time          `json:"expires_at"`
}

type sig0IdentityPatch struct {
	KeyRR     *string              `json:"key_rr"`
	Grants    *[]service.TSIGGrant `json:"grants"`
	Enabled   *bool                `json:"enabled"`
	ExpiresAt json.RawMessage      `json:"expires_at"`
}

func (h *Handler) apiListSIG0Identities(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	identities, total, err := h.svc.SIG0IdentitiesPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, identities, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiReadSIG0Identity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "identity_id")
	if !ok {
		notFound(w)
		return
	}
	identity, err := h.svc.SIG0Identity(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, identity)
}

func (h *Handler) apiCreateSIG0Identity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body sig0IdentityInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	identity, err := h.svc.CreateSIG0Identity(r.Context(), access.Org.ID, c.UserID,
		body.KeyRR, body.Grants, body.ExpiresAt)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, identity)
}

func (h *Handler) apiUpdateSIG0Identity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "identity_id")
	if !ok {
		notFound(w)
		return
	}
	var body sig0IdentityPatch
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	current, err := h.svc.SIG0Identity(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	grants := make([]service.TSIGGrant, 0)
	if err := json.Unmarshal(current.Grants, &grants); err != nil {
		sendErr(w, err)
		return
	}
	if body.Grants != nil {
		grants = *body.Grants
	}
	keyRR := current.KeyRR
	if body.KeyRR != nil {
		keyRR = *body.KeyRR
	}
	enabled := current.Enabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	expiresAt := current.ExpiresAt
	if len(body.ExpiresAt) != 0 {
		expiresAt = nil
		if string(body.ExpiresAt) != "null" {
			var value time.Time
			if err := json.Unmarshal(body.ExpiresAt, &value); err != nil {
				badRequest(w)
				return
			}
			expiresAt = &value
		}
	}
	identity, err := h.svc.UpdateSIG0Identity(r.Context(), access.Org.ID, c.UserID, id,
		keyRR, grants, enabled, expiresAt)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, identity)
}

func (h *Handler) apiDeleteSIG0Identity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "identity_id")
	if !ok {
		notFound(w)
		return
	}
	current, err := h.svc.SIG0Identity(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	grants := make([]service.TSIGGrant, 0)
	if err := json.Unmarshal(current.Grants, &grants); err != nil {
		sendErr(w, err)
		return
	}
	if _, err := h.svc.UpdateSIG0Identity(r.Context(), access.Org.ID, c.UserID, id,
		current.KeyRR, grants, false, current.ExpiresAt); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"revoked": true})
}
