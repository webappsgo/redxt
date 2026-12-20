package handler

import (
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

// apiListDomains lists an organization's custom domains.
func (h *Handler) apiListDomains(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, perPage, ok := domainListPage(r)
	if !ok || page > int(^uint(0)>>1)/perPage {
		badRequest(w)
		return
	}
	domains, total, err := h.svc.ListOrgDomainsPage(r.Context(), access.Org.ID, c.UserID, perPage, (page-1)*perPage)
	if err != nil {
		sendErr(w, err)
		return
	}

	out := make([]domainView, 0, len(domains))
	for _, d := range domains {
		out = append(out, newDomainView(d))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = apierror.SendOKWithPagination(w, out, listPagination{Page: page, PerPage: perPage, Total: total, TotalPages: (total + perPage - 1) / perPage})
}

// apiAddDomain claims a custom domain for an organization.
//
// The domain is recorded unverified and serves nothing until ownership
// is proved, so claiming a name another operator controls gains the
// caller no reach over it.
func (h *Handler) apiAddDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}

	var body struct {
		Domain  string `json:"domain"`
		Purpose string `json:"purpose"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Domain = formValue(r, "domain")
		body.Purpose = formValue(r, "purpose")
	}

	domain, err := h.svc.AddDomain(r.Context(), access.Org.ID, c.UserID, service.AddDomainInput{
		Domain:  body.Domain,
		Purpose: body.Purpose,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	verification := service.VerificationRecord{
		Name:  service.VerificationPrefix + strings.TrimPrefix(domain.Name, "*."),
		Type:  "TXT",
		Value: domain.VerificationToken,
	}
	sendOK(w, map[string]any{
		"id": domain.ID, "domain": domain.Name, "status": domain.Status,
		"verification_status": domain.VerificationStatus,
		"verification_token":  domain.VerificationToken,
		"dns_instructions":    h.domainDNS(verification, h.requestLanguage(w, r)),
	})
}

// apiUpdateDomain changes what a verified domain is used for.
func (h *Handler) apiUpdateDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}

	var body struct {
		Purpose string `json:"purpose"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Purpose = formValue(r, "purpose")
	}

	err = h.svc.SetDomainPurpose(r.Context(), access.Org.ID, c.UserID, domain.ID, body.Purpose)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"id": domain.ID, "domain": domain.Name, "purpose": body.Purpose})
}

// apiRemoveDomain releases a custom domain.
func (h *Handler) apiRemoveDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	name := r.PathValue("domain")
	if name == "" {
		notFound(w)
		return
	}
	if err := h.svc.RemoveOrgDomain(r.Context(), access.Org.ID, c.UserID, name); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"removed": true})
}

// apiVerifyDomain checks the published record and activates the domain.
//
// A certificate is requested from the server's existing ACME manager as
// part of that activation, so a custom domain is served over the same
// TLS path as every other name this server answers for.
func (h *Handler) apiVerifyDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	name := r.PathValue("domain")
	if name == "" {
		notFound(w)
		return
	}
	domain, err := h.svc.VerifyOrgDomain(r.Context(), access.Org.ID, c.UserID, name)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newDomainView(domain))
}

func (h *Handler) apiGetOrgDomain(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newDomainView(domain))
}

func (h *Handler) apiOrgDomainDNS(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	record, err := h.svc.OrgVerificationInstructions(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, h.domainDNS(record, h.requestLanguage(w, r)))
}

func (h *Handler) apiOrgDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, domainSSLStatus(domain))
}

func (h *Handler) apiConfigureOrgDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body struct {
		Challenge   string            `json:"challenge"`
		Provider    string            `json:"provider"`
		Credentials map[string]string `json:"credentials"`
	}
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	domain, err := h.svc.ConfigureOrgDomainSSL(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"), service.DomainSSLInput{
		Challenge: body.Challenge, Provider: body.Provider, Credentials: body.Credentials,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, domainSSLStatus(domain))
}

func (h *Handler) apiRenewOrgDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.RenewOrgDomainSSL(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, domainSSLStatus(domain))
}
