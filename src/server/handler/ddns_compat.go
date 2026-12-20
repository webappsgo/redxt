package handler

import (
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) ddnsDuckDNSUpdate(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	ipv4, ipv6 := ddnsAddressInputs(query.Get("ip"))
	if address := query.Get("address"); address != "" && ipv4 == nil && ipv6 == nil {
		ipv4, ipv6 = ddnsAddressInputs(address)
	}
	clear, err := ddnsClearValue(query.Get("clear"))
	if err != nil {
		ddnsTextResponse(w, http.StatusOK, "KO\n")
		return
	}
	result, err := h.svc.ApplyDDNSUpdateWithToken(r.Context(), query.Get("token"), query.Get("domains"), service.DDNSUpdateInput{
		IPv4: ipv4, IPv6: ipv6, TXT: optionalQueryValue(query, "txt"),
		Clear: clear, ClientIP: h.clientIP(r), Protocol: "duckdns",
	})
	if err != nil {
		ddnsTextResponse(w, http.StatusOK, "KO\n")
		return
	}
	_ = result
	ddnsTextResponse(w, http.StatusOK, "OK\n")
}

func (h *Handler) ddnsDynDNSUpdate(w http.ResponseWriter, r *http.Request) {
	username, password, _ := r.BasicAuth()
	credential := password
	if credential == "" {
		credential = username
	}
	query := r.URL.Query()
	ipv4, ipv6 := ddnsAddressInputs(query.Get("myip"))
	if address := query.Get("myipv6"); address != "" {
		_, ipv6 = ddnsAddressInputs(address)
	}
	if ipv4 == nil && ipv6 == nil {
		ipv4, ipv6 = ddnsAddressInputs(query.Get("ip"))
	}
	result, err := h.svc.ApplyDDNSUpdateWithToken(r.Context(), credential, query.Get("hostname"), service.DDNSUpdateInput{
		IPv4: ipv4, IPv6: ipv6, ClientIP: h.clientIP(r), Protocol: "dyndns2",
	})
	if err != nil {
		response := "911\n"
		if errors.Is(err, service.ErrInvalidCredentials) || errors.Is(err, service.ErrForbidden) {
			response = "badauth\n"
		} else if errors.Is(err, service.ErrValidation) {
			response = "nohost\n"
		}
		ddnsTextResponse(w, http.StatusOK, response)
		return
	}
	state := "good"
	if !result.Updated {
		state = "nochg"
	}
	address := result.IPv4
	if address == "" {
		address = result.IPv6
	}
	ddnsTextResponse(w, http.StatusOK, state+" "+address+"\n")
}

func (h *Handler) ddnsFreeDNSUpdate(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	ipv4, ipv6 := ddnsAddressInputs(query.Get("address"))
	if ipv4 == nil && ipv6 == nil {
		ipv4, ipv6 = ddnsAddressInputs(query.Get("ip"))
	}
	result, err := h.svc.ApplyDDNSUpdateWithToken(r.Context(), query.Get("token"), query.Get("hostname"), service.DDNSUpdateInput{
		IPv4: ipv4, IPv6: ipv6, ClientIP: h.clientIP(r), Protocol: "freedns",
	})
	if err != nil {
		ddnsTextResponse(w, http.StatusOK, "ERROR\n")
		return
	}
	_ = result
	ddnsTextResponse(w, http.StatusOK, "Updated\n")
}

func optionalQueryValue(query map[string][]string, key string) *string {
	values, ok := query[key]
	if !ok || len(values) == 0 {
		return nil
	}
	value := values[len(values)-1]
	return &value
}

func ddnsAddressInputs(raw string) (*string, *string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, nil
	}
	if parsed := net.ParseIP(value); parsed != nil && parsed.To4() != nil {
		return &value, nil
	}
	return nil, &value
}

func ddnsClearValue(raw string) (bool, error) {
	return config.ParseBool(strings.TrimSpace(raw), false)
}

func ddnsTextResponse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
