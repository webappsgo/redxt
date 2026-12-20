package handler

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/cve"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/urlvars"
)

const maxPublicDatasetPage = 100

type whoAmIResponse struct {
	ClientIP     string  `json:"client_ip"`
	Transport    string  `json:"transport"`
	ECS          *string `json:"ecs"`
	ResolverPath *string `json:"resolver_path"`
}

func (h *Handler) apiPublicDatasetSearch(w http.ResponseWriter, r *http.Request) {
	if domain, ok := middleware.CustomDomainFromContext(r.Context()); ok {
		h.customDomainDatasetSearch(w, r, domain)
		return
	}
	isCVE := isCVEDataset(r.PathValue("dataset"))
	if isCVE && (h.cve == nil || h.cve.HealthStatus(time.Now().UTC()) == "error") {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	if len(query) > 256 {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	limit, valid := publicPaginationInt(r, "limit", maxPublicDatasetPage)
	if !valid || limit < 1 || limit > maxPublicDatasetPage {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	offset, valid := publicPaginationInt(r, "offset", 0)
	if !valid || offset < 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var results any
	var total int
	if isCVE {
		excludedIDs := make(map[string]struct{})
		for _, id := range h.restrictedPublicContentIDs(r, "cve") {
			excludedIDs[id] = struct{}{}
		}
		results, total = h.cve.SearchExcluding(query, offset, limit, excludedIDs)
	} else {
		publicStore := h.datasetStore()
		if publicStore == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		dataset, err := publicStore.PublicOrgDataZoneByDataset(r.Context(), r.PathValue("dataset"))
		if errors.Is(err, store.ErrNotFound) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		items, count, err := publicStore.SearchOrgDatasetRecordsExcluding(r.Context(), dataset.OrgID, dataset.ID, query, limit, offset, h.restrictedDatasetRecordIDs(r, "dataset"))
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		entries := make([]publicOrgDatasetEntry, 0, len(items))
		for _, item := range items {
			entries = append(entries, publicOrgDatasetEntry{Key: item.Key, Value: item.Value})
		}
		results, total = entries, count
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = apierror.WriteJSON(w, apierror.Response{
		OK: true, Data: results,
		Pagination: map[string]int{"total": total, "limit": limit, "offset": offset},
	})
}

func (h *Handler) apiPublicDatasetEntry(w http.ResponseWriter, r *http.Request) {
	if domain, ok := middleware.CustomDomainFromContext(r.Context()); ok {
		h.customDomainDatasetEntry(w, r, domain)
		return
	}
	if isCVEDataset(r.PathValue("dataset")) {
		if h.cve == nil || h.cve.HealthStatus(time.Now().UTC()) == "error" {
			_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
			return
		}
		id := strings.ToUpper(strings.TrimSpace(r.PathValue("key")))
		if id == "" || len(id) > 32 {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		record, ok := h.cve.Lookup(id)
		if !ok {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if h.publicContentRestricted(r, "cve", id) {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: record})
		return
	}
	publicStore := h.datasetStore()
	if publicStore == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	dataset, err := publicStore.PublicOrgDataZoneByDataset(r.Context(), r.PathValue("dataset"))
	if errors.Is(err, store.ErrNotFound) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	item, err := publicStore.OrgDatasetRecordByKey(r.Context(), dataset.OrgID, dataset.ID, r.PathValue("key"))
	if errors.Is(err, store.ErrNotFound) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if h.publicContentRestricted(r, "dataset", strconv.FormatInt(item.ID, 10)) {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: publicOrgDatasetEntry{Key: item.Key, Value: item.Value}})
}

func (h *Handler) datasetStore() *store.Store {
	if h.svc != nil && h.svc.Store() != nil {
		return h.svc.Store()
	}
	return h.publicStore
}

type publicOrgDatasetEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CustomDomainGateway serves the vanity data paths admitted for a gateway
// custom domain. Versioned API requests continue through the API router.
func (h *Handler) CustomDomainGateway() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) == 3 && parts[0] == "data" {
			parts = parts[1:]
		}
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		r.SetPathValue("dataset", parts[0])
		r.SetPathValue("key", parts[1])
		h.apiPublicDatasetEntry(w, r)
	})
}

func (h *Handler) customDomainDatasetSearch(w http.ResponseWriter, r *http.Request, domain model.Domain) {
	if domain.Purpose != model.PurposeGateway || h.svc == nil || domain.OrgID <= 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	if len(query) > 256 {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	limit, valid := publicPaginationInt(r, "limit", maxPublicDatasetPage)
	if !valid || limit < 1 || limit > maxPublicDatasetPage {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	offset, valid := publicPaginationInt(r, "offset", 0)
	if !valid || offset < 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	publicStore := h.svc.Store()
	dataset, err := publicStore.OrgDataZoneByDataset(r.Context(), domain.OrgID, r.PathValue("dataset"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	items, total, err := publicStore.SearchOrgDatasetRecordsExcluding(r.Context(), domain.OrgID, dataset.ID, query, limit, offset, h.restrictedDatasetRecordIDs(r, "dataset"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	entries := make([]publicOrgDatasetEntry, 0, len(items))
	for _, item := range items {
		entries = append(entries, publicOrgDatasetEntry{Key: item.Key, Value: item.Value})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = apierror.WriteJSON(w, apierror.Response{
		OK: true, Data: entries,
		Pagination: map[string]int{"total": total, "limit": limit, "offset": offset},
	})
}

func (h *Handler) customDomainDatasetEntry(w http.ResponseWriter, r *http.Request, domain model.Domain) {
	if domain.Purpose != model.PurposeGateway || h.svc == nil || domain.OrgID <= 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	publicStore := h.svc.Store()
	dataset, err := publicStore.OrgDataZoneByDataset(r.Context(), domain.OrgID, r.PathValue("dataset"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	item, err := publicStore.OrgDatasetRecordByKey(r.Context(), domain.OrgID, dataset.ID, r.PathValue("key"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if h.publicContentRestricted(r, "dataset", strconv.FormatInt(item.ID, 10)) {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: publicOrgDatasetEntry{Key: item.Key, Value: item.Value}})
}

func (h *Handler) publicContentRestricted(r *http.Request, resourceType, canonicalID string) bool {
	if h == nil || h.config == nil || r == nil || middleware.IsAllowlisted(r.Context()) {
		return false
	}
	bucket := h.publicGeoIPBucket(r)
	if bucket == "" {
		return false
	}
	target := resourceType + ":" + canonicalID
	for country, ids := range h.config.Server.GeoIP.ContentRestrictions {
		if !strings.EqualFold(country, bucket) {
			continue
		}
		for _, id := range ids {
			if id == target {
				return true
			}
		}
	}
	return false
}

func (h *Handler) restrictedPublicContentIDs(r *http.Request, resourceType string) []string {
	if h == nil || h.config == nil || r == nil || middleware.IsAllowlisted(r.Context()) {
		return nil
	}
	bucket := h.publicGeoIPBucket(r)
	if bucket == "" {
		return nil
	}
	prefix := resourceType + ":"
	ids := make([]string, 0)
	for country, values := range h.config.Server.GeoIP.ContentRestrictions {
		if !strings.EqualFold(country, bucket) {
			continue
		}
		for _, value := range values {
			if strings.HasPrefix(value, prefix) {
				ids = append(ids, strings.TrimPrefix(value, prefix))
			}
		}
	}
	return ids
}

func (h *Handler) restrictedDatasetRecordIDs(r *http.Request, resourceType string) []int64 {
	values := h.restrictedPublicContentIDs(r, resourceType)
	ids := make([]int64, 0, len(values))
	for _, value := range values {
		id, err := strconv.ParseInt(value, 10, 64)
		if err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

func (h *Handler) publicGeoIPBucket(r *http.Request) string {
	if h == nil || h.config == nil || r == nil {
		return ""
	}
	onionAddress := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.config.Server.Tor.OnionAddress), "."))
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	if onionAddress != "" && host == onionAddress {
		return "TOR"
	}
	geo, ok := middleware.GeoFromContext(r.Context())
	if !ok || !geo.CountryLookupAvailable {
		return ""
	}
	if country := strings.ToUpper(strings.TrimSpace(geo.Country)); country != "" {
		return country
	}
	return "UNKNOWN"
}

func isCVEDataset(dataset string) bool {
	return strings.EqualFold(strings.TrimSpace(dataset), "cve") || strings.EqualFold(strings.TrimSpace(dataset), "cvedex")
}

func publicPaginationInt(r *http.Request, key string, fallback int) (int, bool) {
	value := r.URL.Query().Get(key)
	if value == "" {
		return queryInt(r, key, fallback), true
	}
	parsed, err := strconv.Atoi(value)
	return parsed, err == nil
}

// PublicDataHosts dispatches the cve and data virtual hosts when the main
// router has no more-specific path. It returns false for unrelated hosts.
func PublicDataHosts(cfg *config.Config, urls *urlvars.Resolver, updater *cve.Updater, stores ...*store.Store) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if cfg == nil || urls == nil {
			return false
		}
		baseDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(urls.StartupFQDN()), "."))
		baseDomain = strings.TrimPrefix(baseDomain, "www.")
		if baseDomain == "" || net.ParseIP(baseDomain) != nil {
			return false
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if parsedHost, _, err := net.SplitHostPort(host); err == nil {
			host = parsedHost
		}
		publicData := &Handler{config: cfg, cve: updater}
		if len(stores) > 0 {
			publicData.publicStore = stores[0]
		}
		switch host {
		case "cve." + baseDomain:
			if r.Method != http.MethodGet {
				return false
			}
			if r.URL.Path == "/search" {
				r.SetPathValue("dataset", "cve")
				publicData.apiPublicDatasetSearch(w, r)
				return true
			}
			id := strings.ToUpper(strings.Trim(strings.TrimSpace(r.URL.Path), "/"))
			if !validCVEID(id) {
				return false
			}
			http.Redirect(w, r, "https://nvd.nist.gov/vuln/detail/"+id, http.StatusFound)
			return true
		case "data." + baseDomain:
			if r.Method != http.MethodGet {
				return false
			}
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			if len(parts) == 3 && parts[0] == "data" {
				parts = parts[1:]
			}
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return false
			}
			r.SetPathValue("dataset", parts[0])
			r.SetPathValue("key", parts[1])
			publicData.apiPublicDatasetEntry(w, r)
			return true
		case "whoami." + baseDomain:
			if r.Method != http.MethodGet || r.URL.Path != "/" {
				return false
			}
			proto, _, _ := urls.URLVars(r)
			response := whoAmIResponse{Transport: proto}
			response.ClientIP = urls.ClientIP(r)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(response)
			return true
		case "rdap." + baseDomain:
			if len(stores) > 0 {
				publicData.publicStore = stores[0]
			}
			if r.Method != http.MethodGet {
				publicData.writeRDAPError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
				return true
			}
			publicData.serveRDAP(w, r)
			return true
		case "ddns." + baseDomain:
			if len(stores) > 0 {
				publicData.publicStore = stores[0]
			}
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/register":
				publicData.acmeDNSRegister(w, r)
			case r.Method == http.MethodPost && r.URL.Path == "/update":
				publicData.acmeDNSUpdate(w, r, urls)
			default:
				return false
			}
			return true
		default:
			return false
		}
	}
}

func validCVEID(id string) bool {
	parts := strings.Split(id, "-")
	if len(parts) != 3 || parts[0] != "CVE" || len(parts[1]) != 4 || len(parts[2]) < 4 {
		return false
	}
	for _, part := range parts[1:] {
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}
