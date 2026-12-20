package handler

import (
	"net/http"
	"net/http/httptest"
	"strconv"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
)

type customDomainParkingPageData struct {
	Domain string
}

// CustomDomainParkingHandler serves the read-only parking surface for an
// active, verified custom domain whose purpose is parking.
func (h *Handler) CustomDomainParkingHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain, ok := middleware.CustomDomainFromContext(r.Context())
		if !ok || domain.Purpose != model.PurposeParking {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		lang := h.requestLanguage(httptest.NewRecorder(), r)
		title := i18n.Translate(lang, "domain_pages.parking_title")
		if r.Method == http.MethodHead {
			request := r.Clone(r.Context())
			request.Method = http.MethodGet
			recorder := httptest.NewRecorder()
			h.render(recorder, request, http.StatusOK, "custom_domain_parking", title, customDomainParkingPageData{Domain: domain.Name})
			for key, values := range recorder.Header() {
				if key == "Set-Cookie" {
					continue
				}
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			if w.Header().Get("Content-Length") == "" {
				w.Header().Set("Content-Length", strconv.Itoa(recorder.Body.Len()))
			}
			w.WriteHeader(recorder.Code)
			return
		}
		h.render(w, r, http.StatusOK, "custom_domain_parking", title, customDomainParkingPageData{Domain: domain.Name})
	})
}
