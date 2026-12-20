package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
)

const maxDomainListPage = 100

func domainListPage(r *http.Request) (int, int, bool) {
	page, perPage := 1, 25
	for key, target := range map[string]*int{"page": &page, "per_page": &perPage} {
		values, exists := r.URL.Query()[key]
		if !exists {
			continue
		}
		if len(values) != 1 {
			return 0, 0, false
		}
		value, err := strconv.Atoi(values[0])
		if err != nil || value < 1 {
			return 0, 0, false
		}
		*target = value
	}
	if perPage > maxDomainListPage {
		perPage = maxDomainListPage
	}
	return page, perPage, true
}

type domainDNSInstructions struct {
	Verification domainDNSRecord `json:"verification"`
	Routing      domainDNSRoute  `json:"routing"`
}

type domainDNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type domainDNSRoute struct {
	Target       string   `json:"target"`
	TargetIPs    []string `json:"target_ips"`
	Instructions string   `json:"instructions"`
}

func (h *Handler) domainDNS(record service.VerificationRecord, lang string) domainDNSInstructions {
	target := h.publicURLs.StartupFQDN()
	ipv4, ipv6 := h.publicURLs.PublicIPs()
	ips := make([]string, 0, 2)
	if ipv4 != "" {
		ips = append(ips, ipv4)
	}
	if ipv6 != "" {
		ips = append(ips, ipv6)
	}
	instructions := i18n.TranslateFormat(lang, "domain_pages.routing_instructions", map[string]string{"target": target})
	if len(ips) == 0 {
		instructions = i18n.TranslateFormat(lang, "domain_pages.routing_instructions_no_ips", map[string]string{"target": target})
	}
	return domainDNSInstructions{
		Verification: domainDNSRecord{Type: record.Type, Name: record.Name, Value: record.Value},
		Routing:      domainDNSRoute{Target: target, TargetIPs: ips, Instructions: instructions},
	}
}

func (h *Handler) apiListUserDomains(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	page, perPage, ok := domainListPage(r)
	if !ok || page > int(^uint(0)>>1)/perPage {
		badRequest(w)
		return
	}
	domains, total, err := h.svc.ListUserDomainsPage(r.Context(), c.UserID, perPage, (page-1)*perPage)
	if err != nil {
		sendErr(w, err)
		return
	}
	out := make([]domainView, 0, len(domains))
	for _, domain := range domains {
		out = append(out, newDomainView(domain))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = apierror.SendOKWithPagination(w, out, listPagination{Page: page, PerPage: perPage, Total: total, TotalPages: (total + perPage - 1) / perPage})
}

func (h *Handler) apiAddUserDomain(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Domain = formValue(r, "domain")
	}
	domain, err := h.svc.AddUserDomain(r.Context(), c.UserID, service.AddDomainInput{Domain: body.Domain})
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
		"id":                  domain.ID,
		"domain":              domain.Name,
		"status":              domain.Status,
		"verification_status": domain.VerificationStatus,
		"verification_token":  domain.VerificationToken,
		"dns_instructions":    h.domainDNS(verification, h.requestLanguage(w, r)),
	})
}

func (h *Handler) apiGetUserDomain(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.UserDomain(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newDomainView(domain))
}

func (h *Handler) apiRemoveUserDomain(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if err := h.svc.RemoveUserDomain(r.Context(), c.UserID, r.PathValue("domain")); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"removed": true})
}

func (h *Handler) apiUserDomainDNS(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	record, err := h.svc.UserVerificationInstructions(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, h.domainDNS(record, h.requestLanguage(w, r)))
}

func (h *Handler) apiUserDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.UserDomain(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	status := map[string]any{
		"domain":        domain.Name,
		"ssl_enabled":   domain.SSLEnabled,
		"ssl_status":    domain.SSLStatus,
		"ssl_challenge": domain.SSLChallenge,
	}
	if !domain.SSLIssuedAt.IsZero() {
		status["ssl_issued_at"] = domain.SSLIssuedAt
	}
	if !domain.SSLExpiresAt.IsZero() {
		status["ssl_expires_at"] = domain.SSLExpiresAt
	}
	sendOK(w, status)
}

func (h *Handler) apiConfigureUserDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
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
	domain, err := h.svc.ConfigureUserDomainSSL(r.Context(), c.UserID, r.PathValue("domain"), service.DomainSSLInput{
		Challenge: body.Challenge, Provider: body.Provider, Credentials: body.Credentials,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, domainSSLStatus(domain))
}

func (h *Handler) apiRenewUserDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.RenewUserDomainSSL(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, domainSSLStatus(domain))
}

func domainSSLStatus(domain model.Domain) map[string]any {
	status := map[string]any{
		"domain":        domain.Name,
		"ssl_enabled":   domain.SSLEnabled,
		"ssl_status":    domain.SSLStatus,
		"ssl_challenge": domain.SSLChallenge,
	}
	if !domain.SSLIssuedAt.IsZero() {
		status["ssl_issued_at"] = domain.SSLIssuedAt
	}
	if !domain.SSLExpiresAt.IsZero() {
		status["ssl_expires_at"] = domain.SSLExpiresAt
	}
	return status
}

func (h *Handler) apiVerifyUserDomain(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.VerifyUserDomain(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newDomainView(domain))
}
