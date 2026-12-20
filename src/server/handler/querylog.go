package handler

import (
	"net/http"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/store"
)

const maxQueryLogPage = 100

func (h *Handler) apiZoneQueryLogs(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	query := r.URL.Query()
	for _, name := range []string{"qname", "qtype", "rcode", "transport", "since", "until", "limit", "offset"} {
		if len(query[name]) > 1 {
			badRequest(w)
			return
		}
	}
	filter := store.QueryLogFilter{
		QName:     strings.TrimSpace(query.Get("qname")),
		QType:     strings.ToUpper(strings.TrimSpace(query.Get("qtype"))),
		RCode:     strings.ToUpper(strings.TrimSpace(query.Get("rcode"))),
		Transport: strings.ToLower(strings.TrimSpace(query.Get("transport"))),
		Limit:     queryInt(r, "limit", 50),
		Offset:    queryInt(r, "offset", 0),
	}
	if filter.QName != "" {
		filter.QName = mdns.Fqdn(strings.ToLower(filter.QName))
	}
	if filter.Limit <= 0 || filter.Limit > maxQueryLogPage {
		filter.Limit = maxQueryLogPage
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	for name, target := range map[string]**time.Time{"since": &filter.Since, "until": &filter.Until} {
		value := strings.TrimSpace(query.Get(name))
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			badRequest(w)
			return
		}
		utc := parsed.UTC()
		*target = &utc
	}
	if filter.Since != nil && filter.Until != nil && !filter.Since.Before(*filter.Until) {
		badRequest(w)
		return
	}
	items, err := h.svc.ZoneQueryLogs(r.Context(), access.Org.ID, c.UserID, zoneID, filter)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, items)
}

func (h *Handler) apiOrganizationAnalytics(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	for _, name := range []string{"since", "until"} {
		if len(query[name]) > 1 {
			badRequest(w)
			return
		}
	}
	var since, until *time.Time
	for name, target := range map[string]**time.Time{"since": &since, "until": &until} {
		value := strings.TrimSpace(query.Get(name))
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			badRequest(w)
			return
		}
		utc := parsed.UTC()
		*target = &utc
	}
	if since != nil && until != nil && !since.Before(*until) {
		badRequest(w)
		return
	}
	result, err := h.svc.OrganizationQueryAnalytics(r.Context(), access.Org.ID, c.UserID, since, until)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}
