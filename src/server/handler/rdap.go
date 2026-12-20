package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"

	"github.com/webappsgo/redxt/src/server/store"
)

type rdapNameserver struct {
	ObjectClassName string `json:"objectClassName"`
	Handle          string `json:"handle,omitempty"`
	LDHName         string `json:"ldhName"`
}

type rdapSecureDNS struct {
	ZoneSigned bool `json:"zoneSigned"`
}

type rdapError struct {
	RDAPConformance []string `json:"rdapConformance"`
	ErrorCode       int      `json:"errorCode"`
	Title           string   `json:"title,omitempty"`
	Description     []string `json:"description,omitempty"`
}

func (h *Handler) serveRDAP(w http.ResponseWriter, r *http.Request) {
	if h.publicStore == nil {
		h.writeRDAPError(w, http.StatusServiceUnavailable, "Service Unavailable")
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "rdap" || parts[2] == "" {
		h.writeRDAPError(w, http.StatusNotFound, "Not Found")
		return
	}
	name, ok := normalizeRDAPName(parts[2])
	if !ok {
		h.writeRDAPError(w, http.StatusBadRequest, "Bad Request")
		return
	}
	switch parts[1] {
	case "domain":
		h.rdapDomainResponse(w, r, name)
	case "nameserver":
		h.rdapNameserverResponse(w, r, name)
	default:
		h.writeRDAPError(w, http.StatusNotFound, "Not Found")
	}
}

func normalizeRDAPName(raw string) (string, bool) {
	name := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if name == "" || strings.Contains(name, "/") {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if _, valid := dns.IsDomainName(ascii + "."); err != nil || len(ascii) > 253 || !valid {
		return "", false
	}
	return strings.ToLower(ascii) + ".", true
}

func (h *Handler) rdapDomainResponse(w http.ResponseWriter, r *http.Request, name string) {
	zone, records, err := h.publicStore.RDAPZoneByName(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		h.writeRDAPError(w, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		h.writeRDAPError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	nameservers := make([]rdapNameserver, 0)
	for _, record := range records {
		if record.Type != "NS" || record.Name != zone.Name || record.Disabled {
			continue
		}
		rr, parseErr := dns.NewRR(zone.Name + " 0 IN NS " + record.RData)
		if parseErr != nil {
			continue
		}
		ns := strings.TrimSuffix(strings.ToLower(rr.(*dns.NS).Ns), ".")
		nameservers = append(nameservers, rdapNameserver{ObjectClassName: "nameserver", Handle: ns, LDHName: ns})
	}
	w.Header().Set("Content-Type", "application/rdap+json; charset=utf-8")
	_ = writeRDAPJSON(w, http.StatusOK, map[string]any{
		"rdapConformance": []string{"rdap_level_0"},
		"objectClassName": "domain",
		"handle":          strings.TrimSuffix(zone.Name, "."),
		"ldhName":         strings.TrimSuffix(zone.Name, "."),
		"status":          []string{"active"},
		"nameservers":     nameservers,
		"secureDNS":       rdapSecureDNS{ZoneSigned: zone.DNSSECEnabled},
	})
}

func (h *Handler) rdapNameserverResponse(w http.ResponseWriter, r *http.Request, name string) {
	exists, err := h.publicStore.RDAPNameserverExists(r.Context(), name)
	if err != nil {
		h.writeRDAPError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if !exists {
		h.writeRDAPError(w, http.StatusNotFound, "Not Found")
		return
	}
	ldhName := strings.TrimSuffix(name, ".")
	w.Header().Set("Content-Type", "application/rdap+json; charset=utf-8")
	_ = writeRDAPJSON(w, http.StatusOK, map[string]any{
		"rdapConformance": []string{"rdap_level_0"},
		"objectClassName": "nameserver",
		"handle":          ldhName,
		"ldhName":         ldhName,
	})
}

func (h *Handler) writeRDAPError(w http.ResponseWriter, status int, title string) {
	w.Header().Set("Content-Type", "application/rdap+json; charset=utf-8")
	_ = writeRDAPJSON(w, status, rdapError{
		RDAPConformance: []string{"rdap_level_0"},
		ErrorCode:       status,
		Title:           title,
	})
}

func writeRDAPJSON(w http.ResponseWriter, status int, value any) error {
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(value)
}
