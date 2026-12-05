package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/i18n"
)

const preferenceSyncPath = "/server/preferences/sync"

var guestPreferenceKey = regexp.MustCompile(`^redxt_pref_[a-z][a-z0-9_]{0,63}$`)

type preferenceSyncExport struct {
	Theme    string            `json:"theme"`
	Language string            `json:"lang"`
	Prefs    map[string]string `json:"prefs"`
	URL      string            `json:"url"`
	Code     string            `json:"code"`
}

type guestPreferencesView struct {
	Theme    string            `json:"theme"`
	Language string            `json:"lang"`
	Prefs    map[string]string `json:"prefs"`
}

type preferenceSyncData struct {
	Theme           string            `json:"theme"`
	Language        string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

type preferenceSyncPageData struct {
	ExportURL  string
	ExportCode string
}

func (h *Handler) webPreferenceSyncPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	data := h.preferenceSyncSnapshot(w, r)
	if httputil.NegotiateFrontend(r) == httputil.FormatText {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", data.URL, data.Code)
		return
	}
	if wantsFrontendJSON(r) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
		return
	}
	h.render(w, r, http.StatusOK, "preferences-sync", i18n.Translate(h.requestLanguage(w, r), "public.pages.sync_title"), preferenceSyncPageData{ExportURL: data.URL, ExportCode: data.Code})
}

func (h *Handler) apiPreferenceSync(w http.ResponseWriter, r *http.Request) {
	data := h.preferenceSyncSnapshot(w, r)
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, data)
}

func (h *Handler) apiGuestPreferences(w http.ResponseWriter, r *http.Request) {
	exported := h.preferenceSyncSnapshot(w, r)
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, guestPreferencesView{Theme: exported.Theme, Language: exported.Language, Prefs: exported.Prefs})
}

func (h *Handler) preferenceSyncSnapshot(w http.ResponseWriter, r *http.Request) preferenceSyncExport {
	query := url.Values{"theme": {h.preferenceTheme(r)}, "lang": {h.preferenceLanguage(r)}}
	prefs := make(map[string]string)
	for _, cookie := range r.Cookies() {
		if !guestPreferenceKey.MatchString(cookie.Name) || len(cookie.Value) > 64 || !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`).MatchString(cookie.Value) {
			continue
		}
		prefs[strings.TrimPrefix(cookie.Name, "redxt_pref_")] = cookie.Value
		query.Set(cookie.Name, cookie.Value)
	}
	canonical := query.Encode()
	code := base64.RawURLEncoding.EncodeToString([]byte(canonical))
	fullURL := ""
	if h.resolveOrigin != nil {
		_, origin := h.resolveOrigin(r)
		if origin != "" {
			fullURL = origin + preferenceSyncPath + "/import?" + canonical
		}
	}
	return preferenceSyncExport{Theme: query.Get("theme"), Language: query.Get("lang"), Prefs: prefs, URL: fullURL, Code: code}
}

func (h *Handler) webPreferenceSyncPost(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		w.Header().Set("Cache-Control", "no-store")
		redirectNoBody(w, preferenceSyncPath)
		return
	}
	values := preferenceSyncInput(r.URL.Query(), r.Form, formValue(r, "code"))
	data := h.applyGuestPreferences(w, r, values)
	target := h.preferenceRedirect(r, preferenceSyncPath)
	if data.ConsentRequired {
		target = addConsentRequired(target)
	}
	w.Header().Set("Cache-Control", "no-store")
	redirectNoBody(w, target)
}

func (h *Handler) webPreferenceSyncImport(w http.ResponseWriter, r *http.Request) {
	values := preferenceSyncInput(r.URL.Query(), nil, r.URL.Query().Get("code"))
	data := h.applyGuestPreferences(w, r, values)
	target := h.preferenceRedirect(r, "/")
	if data.ConsentRequired {
		target = addConsentRequired(target)
	}
	w.Header().Set("Cache-Control", "no-store")
	redirectNoBody(w, target)
}

func (h *Handler) apiPreferenceSyncImport(w http.ResponseWriter, r *http.Request) {
	values := preferenceSyncInput(r.URL.Query(), nil, r.URL.Query().Get("code"))
	data := h.applyGuestPreferences(w, r, values)
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, data)
}

func (h *Handler) apiSaveGuestPreferences(w http.ResponseWriter, r *http.Request) {
	var direct url.Values
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var submitted map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if decoder.Decode(&submitted) != nil {
			badRequest(w)
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			badRequest(w)
			return
		}
		direct = make(url.Values)
		for key, raw := range submitted {
			var value string
			if json.Unmarshal(raw, &value) != nil {
				value = ""
			}
			direct.Set(key, value)
		}
	} else {
		if parseForm(r) != nil {
			badRequest(w)
			return
		}
		direct = r.Form
	}
	data := h.applyGuestPreferences(w, r, preferenceSyncInput(nil, direct, ""))
	if len(data.Applied) == 0 && !data.ConsentRequired {
		badRequest(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, data)
}

func preferenceSyncInput(query, form url.Values, code string) url.Values {
	merged := make(url.Values)
	if strings.TrimSpace(code) != "" {
		if decoded, ok := decodePreferenceCode(code); ok {
			for key, values := range decoded {
				merged[key] = append([]string(nil), values...)
			}
		}
	}
	for _, direct := range []url.Values{query, form} {
		for key, values := range direct {
			if key == "code" || preferenceSyncControl(key) {
				continue
			}
			merged[key] = append([]string(nil), values...)
		}
	}
	return merged
}

func decodePreferenceCode(code string) (url.Values, bool) {
	code = strings.TrimSpace(code)
	if len(code) > 2048 {
		return nil, false
	}
	if q := strings.IndexByte(code, '?'); q >= 0 {
		code = code[q+1:]
	}
	plain := strings.TrimRight(code, "=")
	if strings.Contains(plain, "=") {
		values, err := url.ParseQuery(code)
		return values, err == nil
	}
	decoded, err := base64.URLEncoding.DecodeString(code)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(code)
	}
	if err != nil {
		return nil, false
	}
	values, err := url.ParseQuery(string(decoded))
	return values, err == nil
}

func preferenceSyncControl(key string) bool {
	switch key {
	case "csrf_token", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func (h *Handler) applyGuestPreferences(w http.ResponseWriter, r *http.Request, values url.Values) preferenceSyncData {
	valid := make(url.Values)
	ignored := make([]string, 0)
	considered := 0
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entries := values[key]
		if preferenceSyncControl(key) {
			continue
		}
		considered++
		if considered > 32 || len(entries) == 0 || len(entries[0]) > 64 {
			ignored = append(ignored, key)
			continue
		}
		value := entries[0]
		switch key {
		case "theme":
			if value == "dark" || value == "light" || value == "auto" {
				valid.Set(key, value)
			} else {
				ignored = append(ignored, key)
			}
		case "lang":
			lang := canonicalGuestLanguage(value)
			if lang == "" {
				ignored = append(ignored, key)
			} else {
				valid.Set(key, lang)
			}
		default:
			if guestPreferenceKey.MatchString(key) && regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`).MatchString(value) {
				valid.Set(key, value)
			} else {
				ignored = append(ignored, key)
			}
		}
	}
	consent := readPrivacyConsent(r)
	blocked := !h.config.Server.Privacy.Cookies.Preferences.Enabled || !consent.Preferences || h.privacyOptOutSignal(r)
	applied := make([]string, 0, len(valid))
	if blocked {
		for key := range valid {
			ignored = append(ignored, key)
		}
	} else {
		for key, entries := range valid {
			cookieName := key
			if key == "lang" {
				cookieName = h.config.Server.I18n.CookieName
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: entries[0], Path: "/", MaxAge: privacyCookieMaxAge, Secure: h.requestHTTPS(r), SameSite: http.SameSiteLaxMode})
			applied = append(applied, key)
		}
	}
	sort.Strings(applied)
	sort.Strings(ignored)
	exported := h.preferenceSyncSnapshot(w, r)
	data := preferenceSyncData{Theme: exported.Theme, Language: exported.Language, Prefs: exported.Prefs, Applied: make([]string, 0), Ignored: make([]string, 0)}
	for key, entries := range valid {
		if strings.HasPrefix(key, "redxt_pref_") && contains(applied, key) {
			data.Prefs[strings.TrimPrefix(key, "redxt_pref_")] = entries[0]
		}
	}
	if value, ok := valid["theme"]; ok && contains(applied, "theme") {
		data.Theme = value[0]
	}
	if value, ok := valid["lang"]; ok && contains(applied, "lang") {
		data.Language = value[0]
	}
	data.Applied, data.Ignored = applied, ignored
	data.ConsentRequired = blocked && len(valid) > 0
	return data
}

func (h *Handler) preferenceTheme(r *http.Request) string {
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		return cookie.Value
	}
	return "dark"
}

func (h *Handler) preferenceLanguage(r *http.Request) string {
	if cookie, err := r.Cookie(h.config.Server.I18n.CookieName); err == nil {
		if value := canonicalGuestLanguage(cookie.Value); value != "" {
			return value
		}
	}
	copy := r.Clone(r.Context())
	copy.URL = new(url.URL)
	*copy.URL = *r.URL
	query := copy.URL.Query()
	query.Del("lang")
	copy.URL.RawQuery = query.Encode()
	return i18n.LangFromRequestCookie(copy, h.config.Server.I18n.CookieName)
}

func canonicalGuestLanguage(value string) string {
	value = strings.TrimSpace(value)
	if i18n.IsSupported(strings.ToLower(value)) {
		return strings.ToLower(value)
	}
	parts := strings.Split(strings.ToLower(value), "-")
	if len(parts) > 1 && i18n.IsSupported(parts[0]) {
		return parts[0]
	}
	return ""
}

func (h *Handler) preferenceRedirect(r *http.Request, fallback string) string {
	valid := func(target string) bool {
		return strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") && !strings.HasPrefix(target, "/\\") && !strings.ContainsAny(target, "\r\n")
	}
	if target := strings.TrimSpace(r.FormValue("redirect")); valid(target) && !preferenceRedirectForbidden(target) {
		return target
	}
	if ref := r.Referer(); ref != "" {
		parsed, err := url.Parse(ref)
		sameHost := r.Host
		scheme := requestScheme(r)
		if h.resolveOrigin != nil {
			resolvedScheme, origin := h.resolveOrigin(r)
			if resolvedScheme != "" {
				scheme = resolvedScheme
			}
			if resolved, parseErr := url.Parse(origin); parseErr == nil && resolved.Host != "" {
				sameHost = resolved.Host
			}
		}
		if err == nil {
			sameScheme := strings.EqualFold(parsed.Scheme, scheme)
			if sameScheme && strings.EqualFold(parsed.Host, sameHost) && valid(parsed.RequestURI()) && !preferenceRedirectForbidden(parsed.RequestURI()) {
				return parsed.RequestURI()
			}
		}
	}
	return fallback
}

func requestScheme(r *http.Request) string {
	if r.URL != nil && r.URL.Scheme != "" {
		return r.URL.Scheme
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func preferenceRedirectForbidden(target string) bool {
	path := strings.SplitN(target, "?", 2)[0]
	return path == "/server/preferences" || path == preferenceSyncPath || path == preferenceSyncPath+"/import"
}

func addConsentRequired(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return "/?consent_required=1"
	}
	query := parsed.Query()
	query.Set("consent_required", "1")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func redirectNoBody(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}
