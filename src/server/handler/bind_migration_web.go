package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/common/i18n"
	rextdns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

type bindMigrationPageData struct {
	Slug          string
	Endpoint      string
	TSIGKeyName   string
	TSIGAlgorithm string
	HasReport     bool
	Error         string
	Report        *bindLiveMigrationReport
	ApplyReport   *bindMigrationApplyReport
}

func (h *Handler) webBINDLiveMigrationPage(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	h.render(w, r, http.StatusOK, "bindmigration", i18n.Translate(h.requestLanguage(w, r), "public.pages.zone.migration.title"), bindMigrationPageData{
		Slug: access.Org.Slug,
	})
}

func (h *Handler) webBINDLiveMigrationPreview(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneImportSize+(16<<10))
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	input := bindLiveMigrationInput{
		Configuration: r.PostForm.Get("configuration"),
		Endpoint:      formValue(r, "endpoint"),
		TSIGKeyName:   formValue(r, "tsig_key_name"),
		TSIGAlgorithm: formValue(r, "tsig_algorithm"),
		TSIGSecret:    r.PostForm.Get("tsig_secret"),
	}
	if len(input.Configuration) == 0 || len(input.Configuration) > maxZoneImportSize || len(input.Endpoint) > 512 ||
		len(input.TSIGKeyName) > 255 || len(input.TSIGAlgorithm) > 64 || len(input.TSIGSecret) > 4096 {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	report, err := buildBINDLiveMigrationReport(r.Context(), input, h.config.DNS.Migration.AllowPrivateTargets,
		rextdns.FetchBINDAXFRWithOptions)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	pageData := bindMigrationPageData{
		Slug: access.Org.Slug, Endpoint: input.Endpoint,
		TSIGKeyName: input.TSIGKeyName, TSIGAlgorithm: input.TSIGAlgorithm,
		HasReport: true, Report: &report,
	}
	input.Configuration = ""
	input.TSIGSecret = ""
	h.render(w, r, http.StatusOK, "bindmigration", i18n.Translate(h.requestLanguage(w, r), "public.pages.zone.migration.title"), pageData)
}

func (h *Handler) webBINDLiveMigrationApply(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneImportSize+(16<<10))
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	input := bindLiveMigrationInput{
		Configuration: r.PostForm.Get("configuration"),
		Endpoint:      formValue(r, "endpoint"),
		TSIGKeyName:   formValue(r, "tsig_key_name"),
		TSIGAlgorithm: formValue(r, "tsig_algorithm"),
		TSIGSecret:    r.PostForm.Get("tsig_secret"),
	}
	if len(input.Configuration) == 0 || len(input.Configuration) > maxZoneImportSize || len(input.Endpoint) > 512 ||
		len(input.TSIGKeyName) > 255 || len(input.TSIGAlgorithm) > 64 || len(input.TSIGSecret) > 4096 {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	preview, err := buildBINDLiveMigrationReport(r.Context(), input, h.config.DNS.Migration.AllowPrivateTargets,
		rextdns.FetchBINDAXFRWithOptions)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	result, err := h.applyBINDLiveMigration(r.Context(), access.Org.ID, c.UserID, access, input, preview)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "bindmigration", i18n.Translate(h.requestLanguage(w, r), "public.pages.zone.migration.title"), bindMigrationPageData{
		Slug: access.Org.Slug, ApplyReport: &result,
	})
}
