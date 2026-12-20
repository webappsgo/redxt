package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/urlvars"
)

// CustomDomainDDNSHandler limits a DDNS-purpose custom domain to the
// documented provider update and registration endpoints.
func (h *Handler) CustomDomainDDNSHandler(urls *urlvars.Resolver) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /update", h.ddnsDuckDNSUpdate)
	mux.HandleFunc("GET /nic/update", h.ddnsDynDNSUpdate)
	mux.HandleFunc("GET /update.php", h.ddnsFreeDNSUpdate)
	mux.HandleFunc("POST /register", h.acmeDNSRegister)
	mux.HandleFunc("POST /update", func(w http.ResponseWriter, r *http.Request) {
		h.acmeDNSUpdate(w, r, urls)
	})
	if h.config != nil {
		mux.HandleFunc("POST "+h.config.APIBasePath()+"/ddns/update", h.apiDDNSUpdate)
	}
	return mux
}
