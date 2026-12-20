package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/service"
)

type domainListItem struct {
	Domain    string
	Status    string
	SSLStatus string
}

type domainListPageData struct {
	Slug    string
	Domains []domainListItem
}

func localizedDomainListItem(lang string, domain domainView) domainListItem {
	domain = localizedDomainView(lang, domain)
	return domainListItem{
		Domain:    domain.Domain,
		Status:    domain.StatusDisplay,
		SSLStatus: domain.SSLStatusDisplay,
	}
}

func localizedDomainView(lang string, domain domainView) domainView {
	domain.StatusDisplay = i18n.Translate(lang, domainStatusTranslationKey(domain.Status))
	domain.VerificationStatusDisplay = i18n.Translate(lang, domainVerificationStatusTranslationKey(domain.VerificationStatus))
	domain.SSLStatusDisplay = i18n.Translate(lang, domainSSLStatusTranslationKey(domain.SSLStatus))
	domain.SSLChallengeDisplay = i18n.Translate(lang, domainChallengeTranslationKey(domain.SSLChallenge))
	domain.PurposeDisplay = i18n.Translate(lang, domainPurposeTranslationKey(domain.Purpose))
	return domain
}

func domainStatusTranslationKey(status string) string {
	switch status {
	case "pending", "active", "suspended", "error":
		return "domain_pages.status." + status
	default:
		return "domain_pages.status.unknown"
	}
}

func domainSSLStatusTranslationKey(status string) string {
	switch status {
	case "none", "pending", "active", "expired", "error":
		return "domain_pages.ssl_status." + status
	default:
		return "domain_pages.ssl_status.unknown"
	}
}

func domainVerificationStatusTranslationKey(status string) string {
	switch status {
	case "pending", "verified", "failed":
		return "domain_pages.verification_" + status
	default:
		return "domain_pages.verification_unknown"
	}
}

func domainChallengeTranslationKey(challenge string) string {
	switch challenge {
	case "auto", "http-01", "tls-alpn-01", "dns-01":
		return "domain_pages.challenge_" + strings.ReplaceAll(challenge, "-", "_")
	case "":
		return "domain_pages.challenge_none"
	default:
		return "domain_pages.challenge_unknown"
	}
}

func domainPurposeTranslationKey(purpose string) string {
	switch purpose {
	case "ui", "ddns", "redirect", "parking", "gateway":
		return "domain_pages.purpose_" + purpose
	default:
		return "domain_pages.purpose_unknown"
	}
}

type domainManagePageData struct {
	Slug   string
	Domain domainView
	Record service.VerificationRecord
}

type domainDNSPageData struct {
	Slug   string
	Domain domainView
	DNS    domainDNSInstructions
}

type domainDeletePageData struct {
	Slug   string
	Domain string
}

func (h *Handler) webUserDomains(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	domains, err := h.svc.ListUserDomains(r.Context(), c.UserID)
	if err != nil {
		h.renderErr(w, r, "message", "Custom domains", messageData{}, err)
		return
	}
	lang := h.requestLanguage(w, r)
	views := make([]domainListItem, 0, len(domains))
	for _, domain := range domains {
		views = append(views, localizedDomainListItem(lang, newDomainView(domain)))
	}
	h.render(w, r, http.StatusOK, "userdomains", i18n.Translate(lang, "domain_pages.user_title"), domainListPageData{Domains: views})
}

func (h *Handler) webUserDomainAddPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.webUser(w, r); !ok {
		return
	}
	h.render(w, r, http.StatusOK, "userdomainadd", i18n.Translate(h.requestLanguage(w, r), "domain_pages.user_add_title"), nil)
}

func (h *Handler) webUserDomainAdd(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, "message", "Add custom domain", messageData{}, err)
		return
	}
	domain, err := h.svc.AddUserDomain(r.Context(), c.UserID, service.AddDomainInput{Domain: formValue(r, "domain")})
	if err != nil {
		h.renderErr(w, r, "message", "Add custom domain", messageData{}, err)
		return
	}
	redirect(w, r, "/users/domains/"+domain.Name)
}

func (h *Handler) webUserDomainPage(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.UserDomain(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		h.renderErr(w, r, "message", "Custom domain", messageData{}, err)
		return
	}
	lang := h.requestLanguage(w, r)
	data := domainManagePageData{Domain: localizedDomainView(lang, newDomainView(domain))}
	if !domain.Verified() {
		data.Record, err = h.svc.UserVerificationInstructions(r.Context(), c.UserID, domain.Name)
		if err != nil {
			h.renderErr(w, r, "message", "Custom domain", messageData{}, err)
			return
		}
	}
	h.render(w, r, http.StatusOK, "userdomain", domain.Name, data)
}

func (h *Handler) webUserDomainDNS(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.UserDomain(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		h.renderErr(w, r, "message", "Custom domain DNS", messageData{}, err)
		return
	}
	record, err := h.svc.UserVerificationInstructions(r.Context(), c.UserID, domain.Name)
	if err != nil {
		h.renderErr(w, r, "message", "Custom domain DNS", messageData{}, err)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "userdomaindns", i18n.TranslateFormat(lang, "domain_pages.dns_title", map[string]string{"domain": domain.Name}), domainDNSPageData{
		Domain: localizedDomainView(lang, newDomainView(domain)), DNS: h.domainDNS(record, lang),
	})
}

func (h *Handler) webUserDomainVerify(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if _, err := h.svc.VerifyUserDomain(r.Context(), c.UserID, r.PathValue("domain")); err != nil {
		h.renderErr(w, r, "message", "Custom domain", messageData{}, err)
		return
	}
	redirect(w, r, "/users/domains/"+r.PathValue("domain"))
}

func (h *Handler) webUserDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.UserDomain(r.Context(), c.UserID, r.PathValue("domain"))
	if err != nil {
		h.renderErr(w, r, "message", "Custom domain SSL", messageData{}, err)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "userdomainssl", i18n.TranslateFormat(lang, "domain_pages.ssl_title", map[string]string{"domain": domain.Name}), domainManagePageData{Domain: localizedDomainView(lang, newDomainView(domain))})
}

func (h *Handler) webUserDomainConfigureSSL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	input, err := domainSSLFormInput(r)
	if err != nil {
		h.renderErr(w, r, "message", "Custom domain SSL", messageData{}, err)
		return
	}
	if _, err = h.svc.ConfigureUserDomainSSL(r.Context(), c.UserID, r.PathValue("domain"), input); err != nil {
		h.renderErr(w, r, "message", "Custom domain SSL", messageData{}, err)
		return
	}
	redirect(w, r, "/users/domains/"+r.PathValue("domain")+"/ssl")
}

func (h *Handler) webUserDomainRenewSSL(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if _, err := h.svc.RenewUserDomainSSL(r.Context(), c.UserID, r.PathValue("domain")); err != nil {
		h.renderErr(w, r, "message", "Custom domain SSL", messageData{}, err)
		return
	}
	redirect(w, r, "/users/domains/"+r.PathValue("domain")+"/ssl")
}

func (h *Handler) webUserDomainDeletePage(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	name := r.PathValue("domain")
	if _, err := h.svc.UserDomain(r.Context(), c.UserID, name); err != nil {
		h.renderErr(w, r, "message", "Delete custom domain", messageData{}, err)
		return
	}
	h.render(w, r, http.StatusOK, "userdomaindelete", i18n.TranslateFormat(h.requestLanguage(w, r), "domain_pages.delete_title", map[string]string{"domain": name}), domainDeletePageData{Domain: name})
}

func (h *Handler) webUserDomainDelete(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != r.PathValue("domain") {
		h.renderErr(w, r, "message", "Delete custom domain", messageData{}, service.ErrValidation)
		return
	}
	if err := h.svc.RemoveUserDomain(r.Context(), c.UserID, r.PathValue("domain")); err != nil {
		h.renderErr(w, r, "message", "Delete custom domain", messageData{}, err)
		return
	}
	redirect(w, r, "/users/domains")
}

func (h *Handler) webOrgDomains(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	domains, err := h.svc.ListDomains(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang := h.requestLanguage(w, r)
	views := make([]domainListItem, 0, len(domains))
	for _, domain := range domains {
		views = append(views, localizedDomainListItem(lang, newDomainView(domain)))
	}
	title := i18n.TranslateFormat(lang, "domain_pages.org_title", map[string]string{"slug": access.Org.Name})
	h.render(w, r, http.StatusOK, "orgdomains", title, domainListPageData{Slug: access.Org.Slug, Domains: views})
}

func (h *Handler) webOrgDomainAddPage(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "orgdomainadd", i18n.Translate(h.requestLanguage(w, r), "domain_pages.org_add_title"), domainListPageData{Slug: access.Org.Slug})
}

func (h *Handler) webOrgDomainAdd(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	domain, err := h.svc.AddDomain(r.Context(), access.Org.ID, c.UserID, service.AddDomainInput{Domain: formValue(r, "domain")})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+domain.Name)
}

func (h *Handler) webOrgDomainPage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang := h.requestLanguage(w, r)
	data := domainManagePageData{Slug: access.Org.Slug, Domain: localizedDomainView(lang, newDomainView(domain))}
	if !domain.Verified() {
		data.Record, err = h.svc.OrgVerificationInstructions(r.Context(), access.Org.ID, c.UserID, domain.Name)
		if err != nil {
			h.orgError(w, r, access, err)
			return
		}
	}
	h.render(w, r, http.StatusOK, "orgdomain", domain.Name, data)
}

func (h *Handler) webOrgDomainDNS(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	record, err := h.svc.OrgVerificationInstructions(r.Context(), access.Org.ID, c.UserID, domain.Name)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "orgdomaindns", i18n.TranslateFormat(lang, "domain_pages.dns_title", map[string]string{"domain": domain.Name}), domainDNSPageData{
		Slug: access.Org.Slug, Domain: localizedDomainView(lang, newDomainView(domain)), DNS: h.domainDNS(record, lang),
	})
}

func (h *Handler) webOrgDomainVerify(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if _, err := h.svc.VerifyOrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain")); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+r.PathValue("domain"))
}

func (h *Handler) webOrgDomainSSL(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	domain, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"))
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "orgdomainssl", i18n.TranslateFormat(lang, "domain_pages.ssl_title", map[string]string{"domain": domain.Name}), domainManagePageData{Slug: access.Org.Slug, Domain: localizedDomainView(lang, newDomainView(domain))})
}

func (h *Handler) webOrgDomainConfigureSSL(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	input, err := domainSSLFormInput(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if _, err = h.svc.ConfigureOrgDomainSSL(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain"), input); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+r.PathValue("domain")+"/ssl")
}

func (h *Handler) webOrgDomainRenewSSL(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if _, err := h.svc.RenewOrgDomainSSL(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain")); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains/"+r.PathValue("domain")+"/ssl")
}

func (h *Handler) webOrgDomainDeletePage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	name := r.PathValue("domain")
	if _, err := h.svc.OrgDomain(r.Context(), access.Org.ID, c.UserID, name); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "orgdomaindelete", i18n.TranslateFormat(h.requestLanguage(w, r), "domain_pages.delete_title", map[string]string{"domain": name}), domainDeletePageData{Slug: access.Org.Slug, Domain: name})
}

func (h *Handler) webOrgDomainDelete(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != r.PathValue("domain") {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	if err := h.svc.RemoveOrgDomain(r.Context(), access.Org.ID, c.UserID, r.PathValue("domain")); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/domains")
}

func domainSSLFormInput(r *http.Request) (service.DomainSSLInput, error) {
	if err := parseForm(r); err != nil {
		return service.DomainSSLInput{}, err
	}
	in := service.DomainSSLInput{
		Challenge: formValue(r, "challenge"),
		Provider:  formValue(r, "provider"),
	}
	if raw := formValue(r, "credentials"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &in.Credentials); err != nil {
			return service.DomainSSLInput{}, service.ErrValidation
		}
	}
	return in, nil
}
