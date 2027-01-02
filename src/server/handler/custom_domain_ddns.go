package handler

import (
	"net/http"
	"strings"

	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/urlvars"
)

// CustomDomainDDNSHandler limits a DDNS-purpose custom domain to the
// documented provider update and registration endpoints.
func (h *Handler) CustomDomainDDNSHandler(urls *urlvars.Resolver) http.Handler {
	registry := h.routeRegistry
	if registry == nil {
		registry = redxtserver.NewRouteRegistry(nil, nil)
	}
	mux := registry.Fork(http.NewServeMux(), nil, "api")
	for _, route := range []struct {
		method  string
		path    string
		handler http.HandlerFunc
	}{
		{method: http.MethodGet, path: "/update", handler: h.ddnsDuckDNSUpdate},
		{method: http.MethodGet, path: "/nic/update", handler: h.ddnsDynDNSUpdate},
		{method: http.MethodGet, path: "/update.php", handler: h.ddnsFreeDNSUpdate},
		{method: http.MethodPost, path: "/register", handler: h.acmeDNSRegister},
		{method: http.MethodPost, path: "/update", handler: func(w http.ResponseWriter, r *http.Request) {
			h.acmeDNSUpdate(w, r, urls)
		}},
	} {
		if err := mux.Add(redxtserver.Route{
			Method: route.method, Kind: "api", Path: route.path,
			Class: "standard", Handler: route.handler,
		}); err != nil {
			panic(err)
		}
	}
	if h.config != nil {
		pattern := "POST " + h.config.APIBasePath() + "/ddns/update"
		if err := mux.Mount(pattern, http.HandlerFunc(h.apiDDNSUpdate)); err != nil {
			if addErr := mux.Add(redxtserver.Route{
				Method: http.MethodPost, Kind: "api", Path: strings.TrimPrefix(pattern, "POST "),
				Handler: http.HandlerFunc(h.apiDDNSUpdate),
			}); addErr != nil {
				panic(addErr)
			}
		}
	}
	return mux
}
