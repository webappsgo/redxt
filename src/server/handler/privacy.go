package handler

import (
	"context"
	"encoding/json"
	htmltemplate "html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/common/tracking"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
)

const privacyCookieMaxAge = 365 * 24 * 60 * 60

// PrivacyAuditRecord is one privacy-related event for the append-only
// server audit log.
type PrivacyAuditRecord struct {
	Event     string
	ActorType string
	ActorID   string
	IPAddress string
	Details   map[string]any
}

type privacyConsentState struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

type privacyPageData struct {
	Privacy            config.Privacy
	MorePages          []helpPageLink
	BuildDateTime      string
	DPOName            string
	DPOEmail           string
	ConsentPreferences bool
	ConsentAnalytics   bool
	CCPAOptedOut       bool
	GPCReceived        bool
	PrivacySignal      string
	ConsentRequired    bool
	HTTPS              bool
	Content            privacyBuiltInContent
	TrackingEnabled    bool
	TrackingName       string
	Overlay            bool
}

type privacyBuiltInContent struct {
	DataCollection htmltemplate.HTML
	DataUsage      htmltemplate.HTML
	DataSecurity   htmltemplate.HTML
}

func builtInPrivacyContent(lang string, sold bool) privacyBuiltInContent {
	collection, usage, security := builtInPrivacyText(lang, sold)
	collectionHTML, _ := markdown.RenderOperator("md", collection, false)
	usageHTML, _ := markdown.RenderOperator("md", usage, false)
	securityHTML, _ := markdown.RenderOperator("md", security, false)
	return privacyBuiltInContent{DataCollection: collectionHTML, DataUsage: usageHTML, DataSecurity: securityHTML}
}

func builtInPrivacyText(lang string, sold bool) (string, string, string) {
	usageKey := "public.privacy.content_usage"
	if sold {
		usageKey = "public.privacy.content_usage_sold"
	}
	return i18n.Translate(lang, "public.privacy.content_collection"), i18n.Translate(lang, usageKey), i18n.Translate(lang, "public.privacy.content_security")
}

type privacySignalContextKey struct{}

func (h *Handler) privacySignal(r *http.Request) string {
	if r == nil {
		return ""
	}
	if signal, ok := r.Context().Value(privacySignalContextKey{}).(string); ok {
		return signal
	}
	if strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
		return "sec_gpc"
	}
	if h != nil && h.config.Web.Headers.HonorDNT && strings.TrimSpace(r.Header.Get("DNT")) == "1" {
		return "dnt"
	}
	return ""
}

func (h *Handler) privacyOptOutSignal(r *http.Request) bool {
	return h.privacySignal(r) != ""
}

type dpoPageData struct {
	Name  string
	Email string
}

type dpoContactResponse struct {
	Name       string `json:"name"`
	Email      string `json:"email"`
	PrivacyURL string `json:"privacy_url"`
}

func (h *Handler) dpoContact() (string, string) {
	name := strings.TrimSpace(h.config.Server.Contact.DPO.Name)
	email := strings.TrimSpace(h.config.Server.Contact.DPO.Email)
	if email == "" {
		email = strings.TrimSpace(h.config.Server.Contact.General.Email)
	}
	return name, email
}

func (h *Handler) dpoContactForRequest(r *http.Request) (string, string) {
	name, email := h.dpoContact()
	if h.resolveOrigin == nil {
		return name, email
	}
	_, origin := h.resolveOrigin(r)
	host := strings.ToLower(requestHost(origin))
	if strings.HasSuffix(host, ".onion") {
		return name, strings.TrimSpace(h.config.Server.Tor.ContactEmail)
	}
	if isI2POrigin(origin) {
		return name, ""
	}
	return name, email
}

func (h *Handler) webDPO(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiDPO(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	name, email := h.dpoContactForRequest(r)
	h.render(w, r, http.StatusOK, "dpo", i18n.Translate(lang, "public.dpo.title"), dpoPageData{Name: name, Email: email})
}

func (h *Handler) apiDPO(w http.ResponseWriter, r *http.Request) {
	name, email := h.dpoContactForRequest(r)
	origin := ""
	if h.resolveOrigin != nil {
		_, origin = h.resolveOrigin(r)
	}
	basePath := strings.TrimRight(h.publicURLs.BaseURLPrefix(r), "/")
	privacyPath := basePath + "/server/privacy"
	privacyURL := h.publicURLs.BuildURL(r, privacyPath)
	if origin != "" {
		privacyURL = strings.TrimRight(origin, "/") + privacyPath
	}
	sendOK(w, dpoContactResponse{Name: name, Email: email, PrivacyURL: privacyURL})
}

func (h *Handler) webPrivacy(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiPrivacy(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	zone := h.requestDisplayZone(w, r)
	consent := readPrivacyConsent(r)
	buildDateTime := "unknown"
	if epoch := version.BuildEpoch(); epoch != 0 {
		buildDateTime = commonformat.FormatDateWithPreferences(time.Unix(epoch, 0).In(zone), lang, "auto")
	}
	dpoName, dpoEmail := h.dpoContactForRequest(r)
	privacy := h.config.Server.Privacy
	privacy.ThirdParty.Services = h.privacyThirdPartyServices()
	trackingSnippet, trackingEnabled := tracking.Build(h.config.Server.Tracking)
	data := privacyPageData{
		Privacy:            privacy,
		BuildDateTime:      buildDateTime,
		DPOName:            dpoName,
		DPOEmail:           dpoEmail,
		ConsentPreferences: h.config.Server.Privacy.Cookies.PreferencesEnabled && consent.Preferences,
		ConsentAnalytics:   h.config.Server.Privacy.Cookies.AnalyticsEnabled && consent.Analytics,
		CCPAOptedOut:       privacyOptedOut(r),
		GPCReceived:        strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1",
		PrivacySignal:      h.privacySignal(r),
		HTTPS:              h.requestHTTPS(r),
		Content:            builtInPrivacyContent(lang, h.config.Server.Privacy.Data.Sold),
		TrackingEnabled:    trackingEnabled,
		TrackingName:       trackingSnippet.Name,
		Overlay:            h.trackingOverlayRequest(r),
	}
	h.render(w, r, http.StatusOK, "privacy", i18n.Translate(lang, "public.pages.privacy"), data)
}

func (h *Handler) webSaveConsent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	state := readPrivacyConsent(r)
	state.Essential = true
	state.Timestamp = time.Now().Unix()
	switch r.FormValue("choice") {
	case "accept":
		if h.config.Server.Privacy.Cookies.PreferencesEnabled {
			state.Preferences = true
		}
		if h.config.Server.Privacy.Cookies.AnalyticsEnabled {
			state.Analytics = true
		}
	case "save":
		if h.config.Server.Privacy.Cookies.PreferencesEnabled {
			state.Preferences = r.FormValue("consent_preferences") == "on"
		}
		if h.config.Server.Privacy.Cookies.AnalyticsEnabled {
			state.Analytics = r.FormValue("consent_analytics") == "on"
		}
	}
	if h.privacyOptOutSignal(r) {
		if h.config.Server.Privacy.Cookies.PreferencesEnabled {
			state.Preferences = false
		}
		if h.config.Server.Privacy.Cookies.AnalyticsEnabled {
			state.Analytics = false
		}
	}
	if err := h.recordPrivacyAudit(r, "compliance.consent_updated", map[string]any{
		"consent_type": "cookies", "essential": state.Essential,
		"preferences": state.Preferences, "analytics": state.Analytics,
		"policy_version": h.config.Server.Privacy.Consent.PolicyVersion,
	}); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
		http.SetCookie(w, &http.Cookie{
			Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: privacyCookieMaxAge,
			Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode,
		})
	}
	h.setPrivacyConsent(w, r, state)
	http.Redirect(w, r, "/server/privacy#cookie-preferences", http.StatusSeeOther)
}

func (h *Handler) withPrivacySignal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signal := h.privacySignal(r)
		if signal != "" {
			r = r.WithContext(context.WithValue(r.Context(), privacySignalContextKey{}, signal))
			if err := h.recordPrivacyAudit(r, "compliance.gpc_honored", map[string]any{"signal": signal}); err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) webCCPA(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if !h.config.Server.Privacy.Data.Sold {
		http.Redirect(w, r, "/server/privacy", http.StatusSeeOther)
		return
	}
	if r.FormValue("choice") == "opt-out" {
		if err := h.recordPrivacyAudit(r, "compliance.ccpa_opt_out", map[string]any{"choice": "opt-out"}); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: privacyCookieMaxAge,
			Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode,
		})
		state := readPrivacyConsent(r)
		state.Essential = true
		state.Preferences = false
		state.Analytics = false
		state.Timestamp = time.Now().Unix()
		h.setPrivacyConsent(w, r, state)
	} else if r.FormValue("choice") == "opt-in" && strings.TrimSpace(r.Header.Get("Sec-GPC")) != "1" {
		if err := h.recordPrivacyAudit(r, "compliance.ccpa_opt_out", map[string]any{"choice": "opt-in"}); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: "ccpa_opt_out", Value: "", Path: "/", MaxAge: -1,
			Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode,
		})
	}
	http.Redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
}

func (h *Handler) recordPrivacyAudit(r *http.Request, event string, details map[string]any) error {
	if h == nil || h.privacyAudit == nil {
		return nil
	}
	record := PrivacyAuditRecord{Event: event, ActorType: "anonymous", Details: details}
	if claims, ok := currentUser(r); ok {
		record.ActorType = "regular_user"
		record.ActorID = strconv.FormatInt(claims.UserID, 10)
	}
	if h.clientIP != nil {
		record.IPAddress = h.clientIP(r)
	}
	return h.privacyAudit(r.Context(), record)
}

func (h *Handler) setPrivacyConsent(w http.ResponseWriter, r *http.Request, state privacyConsentState) {
	encoded, err := json.Marshal(state)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/",
		MaxAge: privacyCookieMaxAge, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode,
	})
}

func readPrivacyConsent(r *http.Request) privacyConsentState {
	if r == nil {
		return privacyConsentState{}
	}
	cookie, err := r.Cookie("cookie_consent")
	if err != nil || cookie.Value == "" {
		return privacyConsentState{}
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return privacyConsentState{}
	}
	var state privacyConsentState
	if json.Unmarshal([]byte(decoded), &state) != nil {
		return privacyConsentState{}
	}
	return state
}

func privacyOptedOut(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
		return true
	}
	cookie, err := r.Cookie("ccpa_opt_out")
	return err == nil && cookie.Value == "true"
}

func (h *Handler) requestHTTPS(r *http.Request) bool {
	if h != nil && h.isHTTPS != nil {
		return h.isHTTPS(r)
	}
	return r != nil && r.TLS != nil
}

type privacySummary struct {
	DataStoredOnServer bool `json:"data_stored_on_server"`
	DataSold           bool `json:"data_sold"`
	UserControl        bool `json:"user_control"`
}

type privacyCookieView struct {
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

type privacySharingView struct {
	Condition string `json:"condition"`
	When      string `json:"when"`
	Data      string `json:"data"`
}

type privacyDataView struct {
	Sold           bool                 `json:"sold"`
	StoredOnServer bool                 `json:"stored_on_server"`
	Sharing        []privacySharingView `json:"sharing"`
}

type privacyTrackingView struct {
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"`
	TypeName string `json:"type_name"`
}

type privacyRetentionView struct {
	Period            string `json:"period"`
	ExportAvailable   bool   `json:"export_available"`
	DeletionAvailable bool   `json:"deletion_available"`
}

type privacyThirdPartyView struct {
	Services []privacyServiceView `json:"services"`
}

type privacyServiceView struct {
	Name      string `json:"name"`
	Purpose   string `json:"purpose"`
	DataSent  string `json:"data_sent"`
	PolicyURL string `json:"policy_url"`
}

type privacyCCPAView struct {
	Applicable   bool   `json:"applicable"`
	OptOutURL    string `json:"opt_out_url"`
	UserOptedOut bool   `json:"user_opted_out"`
}

type privacyContentView struct {
	ConsentMessage string `json:"consent_message"`
	DataUsage      string `json:"data_usage"`
}

type privacyResponse struct {
	Summary    privacySummary               `json:"summary"`
	Cookies    map[string]privacyCookieView `json:"cookies"`
	Data       privacyDataView              `json:"data"`
	Tracking   privacyTrackingView          `json:"tracking"`
	Retention  privacyRetentionView         `json:"retention"`
	ThirdParty privacyThirdPartyView        `json:"third_party"`
	CCPA       *privacyCCPAView             `json:"ccpa,omitempty"`
	Content    privacyContentView           `json:"content"`
	Extension  string                       `json:"extension"`
}

func (h *Handler) apiPrivacy(w http.ResponseWriter, r *http.Request) {
	p := h.config.Server.Privacy
	lang := h.requestLanguage(w, r)
	trackingSnippet, trackingEnabled := tracking.Build(h.config.Server.Tracking)
	analyticsDescription := i18n.Translate(lang, "public.privacy.cookies.analytics")
	if p.Data.Sold {
		analyticsDescription += " " + i18n.Translate(lang, "public.privacy.cookies.analytics_suffix_sold")
	} else {
		analyticsDescription += " " + i18n.Translate(lang, "public.privacy.cookies.analytics_suffix_not_sold")
	}
	sharing := make([]privacySharingView, 0, len(p.Data.Sharing))
	for _, item := range p.Data.Sharing {
		sharing = append(sharing, privacySharingView{Condition: item.Condition, When: item.When, Data: item.Data})
	}
	services := make([]privacyServiceView, 0, len(p.ThirdParty.Services)+1)
	for _, item := range h.privacyThirdPartyServices() {
		services = append(services, privacyServiceView{
			Name: item.Name, Purpose: item.Purpose, DataSent: item.DataSent, PolicyURL: item.PolicyURL,
		})
	}
	essentialDescription := i18n.Translate(lang, "public.privacy.cookies.essential")
	preferencesDescription := i18n.Translate(lang, "public.privacy.cookies.preferences")
	_, dataUsage, _ := builtInPrivacyText(lang, p.Data.Sold)
	extension, _ := h.renderOperatorHTML(r, "privacy")
	consentMessage := p.Consent.Message
	if p.Data.Sold {
		consentMessage = p.Consent.MessageIfSold
	}
	response := privacyResponse{
		Summary: privacySummary{DataStoredOnServer: p.Data.StoredOnServer, DataSold: p.Data.Sold, UserControl: true},
		Cookies: map[string]privacyCookieView{
			"essential":   {Enabled: true, Description: essentialDescription},
			"preferences": {Enabled: p.Cookies.PreferencesEnabled, Description: preferencesDescription},
			"analytics":   {Enabled: p.Cookies.AnalyticsEnabled, Description: analyticsDescription},
		},
		Data:       privacyDataView{Sold: p.Data.Sold, StoredOnServer: p.Data.StoredOnServer, Sharing: sharing},
		Tracking:   privacyTrackingView{Enabled: trackingEnabled, Type: h.config.Server.Tracking.Type, TypeName: trackingSnippet.Name},
		Retention:  privacyRetentionView{Period: p.Retention.Period, ExportAvailable: p.Retention.ExportAvailable, DeletionAvailable: p.Retention.DeletionAvailable},
		ThirdParty: privacyThirdPartyView{Services: services},
		Content:    privacyContentView{ConsentMessage: consentMessage, DataUsage: dataUsage},
		Extension:  string(extension),
	}
	if p.Data.Sold {
		response.CCPA = &privacyCCPAView{Applicable: true, OptOutURL: "/server/privacy#ccpa-opt-out", UserOptedOut: privacyOptedOut(r)}
	}
	sendOK(w, response)
}

func (h *Handler) privacyThirdPartyServices() []config.ThirdPartyService {
	services := make([]config.ThirdPartyService, 0, len(h.config.Server.Privacy.ThirdParty.Services)+1)
	if snippet, enabled := tracking.Build(h.config.Server.Tracking); enabled {
		service := config.ThirdPartyService{
			Name: snippet.Name, Purpose: "Usage analytics",
			DataSent: "Page views, browser type, and approximate country/region",
		}
		switch h.config.Server.Tracking.Type {
		case "google":
			service.PolicyURL = "https://policies.google.com/privacy"
		case "matomo":
			service.PolicyURL = "https://matomo.org/privacy-policy/"
		case "piwik":
			service.PolicyURL = "https://matomo.org/privacy-policy/"
		case "owa":
			service.PolicyURL = "https://www.openwebanalytics.com/privacy/"
		case "fathom":
			service.PolicyURL = "https://usefathom.com/privacy"
		case "plausible":
			service.PolicyURL = "https://plausible.io/data-policy"
		case "umami":
			service.PolicyURL = "https://umami.is/privacy"
		case "simple":
			service.PolicyURL = "https://simpleanalytics.com/privacy"
		case "cloudflare":
			service.PolicyURL = "https://www.cloudflare.com/privacypolicy/"
		}
		services = append(services, service)
	}
	services = append(services, h.config.Server.Privacy.ThirdParty.Services...)
	return services
}
