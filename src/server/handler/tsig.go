package handler

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

type tsigKeyInput struct {
	Name      string              `json:"name"`
	Algorithm string              `json:"algorithm"`
	Grants    []service.TSIGGrant `json:"grants"`
	ACMEOnly  bool                `json:"acme_only"`
	ExpiresAt *time.Time          `json:"expires_at"`
}

type tsigKeyPatch struct {
	Grants     *[]service.TSIGGrant `json:"grants"`
	Deprecated *bool                `json:"deprecated"`
	ExpiresAt  *time.Time           `json:"expires_at"`
}

type gssTSIGIdentityInput struct {
	Principal string              `json:"principal"`
	Realm     string              `json:"realm"`
	Grants    []service.TSIGGrant `json:"grants"`
}

type gssTSIGIdentityPatch struct {
	Realm   *string              `json:"realm"`
	Grants  *[]service.TSIGGrant `json:"grants"`
	Enabled *bool                `json:"enabled"`
}

func (h *Handler) apiListGSSTSIGIdentities(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	identities, total, err := h.svc.GSSTSIGIdentitiesPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, identities, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiReadGSSTSIGIdentity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "identity_id")
	if !ok {
		notFound(w)
		return
	}
	identity, err := h.svc.GSSTSIGIdentity(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, identity)
}

func (h *Handler) apiCreateGSSTSIGIdentity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body gssTSIGIdentityInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	identity, err := h.svc.CreateGSSTSIGIdentity(r.Context(), access.Org.ID, c.UserID,
		body.Principal, body.Realm, body.Grants)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, identity)
}

func (h *Handler) apiUpdateGSSTSIGIdentity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "identity_id")
	if !ok {
		notFound(w)
		return
	}
	var body gssTSIGIdentityPatch
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	current, err := h.svc.GSSTSIGIdentity(r.Context(), access.Org.ID, c.UserID, id)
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
	realm := current.Realm
	if body.Realm != nil {
		realm = *body.Realm
	}
	enabled := current.Enabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	identity, err := h.svc.UpdateGSSTSIGIdentity(r.Context(), access.Org.ID, c.UserID, id, realm, grants, enabled)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, identity)
}

func (h *Handler) apiDeleteGSSTSIGIdentity(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "identity_id")
	if !ok {
		notFound(w)
		return
	}
	current, err := h.svc.GSSTSIGIdentity(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	grants := make([]service.TSIGGrant, 0)
	if err := json.Unmarshal(current.Grants, &grants); err != nil {
		sendErr(w, err)
		return
	}
	if _, err := h.svc.UpdateGSSTSIGIdentity(r.Context(), access.Org.ID, c.UserID, id, current.Realm, grants, false); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"revoked": true})
}

func (h *Handler) apiListTSIGKeys(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	keys, total, err := h.svc.TSIGKeysPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, keys, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiReadTSIGKey(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "key_id")
	if !ok {
		notFound(w)
		return
	}
	key, err := h.svc.TSIGKey(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, key)
}

func (h *Handler) apiCreateTSIGKey(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body tsigKeyInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	result, err := h.svc.CreateTSIGKey(r.Context(), access.Org.ID, c.UserID, body.Name,
		body.Algorithm, body.Grants, body.ACMEOnly, body.ExpiresAt)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}

func (h *Handler) apiUpdateTSIGKey(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "key_id")
	if !ok {
		notFound(w)
		return
	}
	var body tsigKeyPatch
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	current, err := h.svc.TSIGKey(r.Context(), access.Org.ID, c.UserID, id)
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
	deprecated := current.Deprecated
	if body.Deprecated != nil {
		deprecated = *body.Deprecated
	}
	expiresAt := current.ExpiresAt
	if body.ExpiresAt != nil {
		expiresAt = body.ExpiresAt
	}
	key, err := h.svc.UpdateTSIGKey(r.Context(), access.Org.ID, c.UserID, id, grants, deprecated, expiresAt)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, key)
}

func (h *Handler) apiDeleteTSIGKey(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "key_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RevokeTSIGKey(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"revoked": true})
}
