package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
)

type customDomainView struct {
	ID                 int64     `json:"id"`
	OwnerType          string    `json:"owner_type"`
	OwnerID            int64     `json:"owner_id"`
	OrgID              int64     `json:"org_id"`
	Domain             string    `json:"domain"`
	Purpose            string    `json:"purpose"`
	VerificationStatus string    `json:"verification_status"`
	Status             string    `json:"status"`
	SSLEnabled         bool      `json:"ssl_enabled"`
	SSLStatus          string    `json:"ssl_status"`
	SSLExpiresAt       time.Time `json:"ssl_expires_at,omitempty"`
	SuspendReason      string    `json:"suspend_reason,omitempty"`
}

type customDomainsPageData struct {
	Domains []customDomainView
	Total   int
	Limit   int
	Offset  int
}

type customDomainDetailData struct {
	Domain customDomainView
	Audit  []customDomainAuditPageView
}

type customDomainAuditPageView struct {
	model.AuditEntry
	CreatedAtDisplay string
	CreatedAtRFC3339 string
}

type customDomainAuditView struct {
	ID        int64     `json:"id"`
	DomainID  int64     `json:"domain_id"`
	Action    string    `json:"action"`
	ActorType string    `json:"actor_type"`
	ActorID   int64     `json:"actor_id,omitempty"`
	Details   string    `json:"details"`
	CreatedAt time.Time `json:"created_at"`
}

type apiCustomDomainDetail struct {
	Domain customDomainView        `json:"domain"`
	Audit  []customDomainAuditView `json:"audit"`
}

func viewCustomDomain(domain model.Domain) customDomainView {
	return customDomainView{
		ID: domain.ID, OwnerType: domain.OwnerType, OwnerID: domain.OwnerID, OrgID: domain.OrgID,
		Domain: domain.Name, Purpose: domain.Purpose, VerificationStatus: domain.VerificationStatus,
		Status: domain.Status, SSLEnabled: domain.SSLEnabled, SSLStatus: domain.SSLStatus,
		SSLExpiresAt: domain.SSLExpiresAt, SuspendReason: domain.SuspendReason,
	}
}

func (h *Handler) customDomainsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	domains, total, err := h.regularUsers.Store().ListAllDomains(r.Context(), 200, 0)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "admincustomdomains", "Custom domains", customDomainsPageData{}, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	views := make([]customDomainView, 0, len(domains))
	for _, domain := range domains {
		views = append(views, viewCustomDomain(domain))
	}
	h.render(w, r, http.StatusOK, "admincustomdomains", "Custom domains", customDomainsPageData{Domains: views, Total: total, Limit: 200})
}

func (h *Handler) customDomainPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	domain, err := h.regularUsers.Store().DomainByName(r.Context(), r.PathValue("domain"))
	if err != nil {
		h.renderErr(w, r, http.StatusNotFound, "admincustomdomaindetail", "Custom domain", customDomainDetailData{}, h.translate(w, r, "admin_panel.not_found"))
		return
	}
	audit, err := h.regularUsers.Store().ListDomainAudit(r.Context(), domain.ID, 100)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "admincustomdomaindetail", domain.Name, customDomainDetailData{Domain: viewCustomDomain(domain)}, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	h.render(w, r, http.StatusOK, "admincustomdomaindetail", domain.Name, customDomainDetailData{
		Domain: viewCustomDomain(domain), Audit: customDomainAuditPageViews(audit, lang, zone, dateFormat, timeFormat),
	})
}

func customDomainAuditPageViews(entries []model.AuditEntry, lang string, zone *time.Location, dateFormat, timeFormat string) []customDomainAuditPageView {
	views := make([]customDomainAuditPageView, 0, len(entries))
	for _, entry := range entries {
		formatted := formatAdminAgentTime(entry.CreatedAt, lang, zone, dateFormat, timeFormat)
		views = append(views, customDomainAuditPageView{
			AuditEntry: entry, CreatedAtDisplay: formatted.Display, CreatedAtRFC3339: formatted.RFC3339,
		})
	}
	return views
}

func (h *Handler) suspendCustomDomainPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "message", "Custom domain", nil, h.translate(w, r, "admin_panel.invalid_form"))
		return
	}
	if err := h.regularUsers.AdminSuspendDomain(r.Context(), r.PathValue("domain"), formValue(r, "reason"), admin.ID); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "message", "Custom domain", nil, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/domains/"+r.PathValue("domain"))
}

func (h *Handler) unsuspendCustomDomainPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "message", "Custom domain", nil, h.translate(w, r, "admin_panel.invalid_form"))
		return
	}
	if err := h.regularUsers.AdminUnsuspendDomain(r.Context(), r.PathValue("domain"), admin.ID); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "message", "Custom domain", nil, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/domains/"+r.PathValue("domain"))
}

func (h *Handler) deleteCustomDomainPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != r.PathValue("domain") {
		h.renderErr(w, r, http.StatusBadRequest, "message", "Custom domain", nil, h.translate(w, r, "admin_panel.invalid_form"))
		return
	}
	if err := h.regularUsers.AdminDeleteDomain(r.Context(), r.PathValue("domain"), admin.ID); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "message", "Custom domain", nil, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/domains")
}

func (h *Handler) apiCustomDomains(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	if h.regularUsers == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	limit, offset := 50, 0
	var err error
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
	}
	if limit > 200 {
		limit = 200
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
	}
	domains, total, err := h.regularUsers.AdminListDomains(r.Context(), limit, offset)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	views := make([]customDomainView, 0, len(domains))
	for _, domain := range domains {
		views = append(views, viewCustomDomain(domain))
	}
	_ = apierror.SendOK(w, map[string]any{"domains": views, "total": total, "limit": limit, "offset": offset})
}

func (h *Handler) apiCustomDomain(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	domain, err := h.regularUsers.AdminDomain(r.Context(), r.PathValue("domain"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	audit, err := h.regularUsers.Store().ListDomainAudit(r.Context(), domain.ID, 100)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, apiCustomDomainDetail{Domain: viewCustomDomain(domain), Audit: viewCustomDomainAudit(audit)})
}

func viewCustomDomainAudit(entries []model.AuditEntry) []customDomainAuditView {
	views := make([]customDomainAuditView, 0, len(entries))
	for _, entry := range entries {
		views = append(views, customDomainAuditView{
			ID: entry.ID, DomainID: entry.SubjectID, Action: entry.Event,
			ActorType: entry.ActorType, ActorID: entry.ActorID, Details: entry.Details, CreatedAt: entry.CreatedAt,
		})
	}
	return views
}

func (h *Handler) apiCustomDomainDelete(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody)).Decode(&body); err != nil || body.Confirm != r.PathValue("domain") {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	adminID := auth.adminID
	if err := h.regularUsers.AdminDeleteDomain(r.Context(), r.PathValue("domain"), adminID); err != nil {
		adminDomainAPIError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]bool{"removed": true})
}

func (h *Handler) apiCustomDomainSuspend(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody)).Decode(&body); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	adminID := auth.adminID
	if err := h.regularUsers.AdminSuspendDomain(r.Context(), r.PathValue("domain"), body.Reason, adminID); err != nil {
		adminDomainAPIError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]bool{"suspended": true})
}

func (h *Handler) apiCustomDomainUnsuspend(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	adminID := auth.adminID
	if err := h.regularUsers.AdminUnsuspendDomain(r.Context(), r.PathValue("domain"), adminID); err != nil {
		adminDomainAPIError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]bool{"suspended": false})
}

func (h *Handler) apiCustomDomainRenewSSL(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	adminID := auth.adminID
	domain, err := h.regularUsers.AdminRenewDomainSSL(r.Context(), r.PathValue("domain"), adminID)
	if err != nil {
		adminDomainAPIError(w, err)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"domain": viewCustomDomain(domain)})
}

func adminDomainAPIError(w http.ResponseWriter, err error) {
	code := apierror.CodeServerError
	switch {
	case errors.Is(err, service.ErrNotFound):
		code = apierror.CodeNotFound
	case errors.Is(err, service.ErrForbidden):
		code = apierror.CodeForbidden
	case errors.Is(err, service.ErrDisabled):
		code = apierror.CodeNotFound
	case errors.Is(err, service.ErrValidation):
		code = apierror.CodeValidationFailed
	}
	_ = apierror.SendError(w, apierror.Wrap(code, err))
}
