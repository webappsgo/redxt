package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func preferenceConsentCookie(t *testing.T) *http.Cookie {
	t.Helper()
	encoded, err := json.Marshal(privacyConsentState{Essential: true, Preferences: true, Timestamp: 1})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/"}
}

func TestPreferenceSyncExportAndImport(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "https", "https://public.example" }
	ts.handler.isHTTPS = func(*http.Request) bool { return true }
	existing := preferenceConsentCookie(t)
	export := ts.do(t, http.MethodGet, ts.base+"/server/preferences/sync", nil,
		existing, &http.Cookie{Name: "theme", Value: "dark"}, &http.Cookie{Name: "lang", Value: "en"},
		&http.Cookie{Name: "redxt_pref_sort", Value: "name"}, &http.Cookie{Name: "cookie_consent", Value: "not-exported"},
		&http.Cookie{Name: "redxt_build", Value: "build-stamp"}, &http.Cookie{Name: "user_session", Value: "session-secret"},
		&http.Cookie{Name: "owner_token", Value: "token-secret"})
	if export.Code != http.StatusOK {
		t.Fatalf("GET preference sync export status = %d, body=%s", export.Code, export.Body.String())
	}
	var exported struct {
		OK   bool `json:"ok"`
		Data struct {
			URL   string            `json:"url"`
			Code  string            `json:"code"`
			Prefs map[string]string `json:"prefs"`
		} `json:"data"`
	}
	if err := json.Unmarshal(export.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if !exported.OK || exported.Data.URL != "https://public.example/server/preferences/sync/import?lang=en&redxt_pref_sort=name&theme=dark" || exported.Data.Prefs["sort"] != "name" {
		t.Fatalf("unexpected preference export: %+v", exported)
	}
	for _, excluded := range []string{"cookie_consent", "redxt_build", "user_session", "owner_token", "session-secret", "token-secret"} {
		if strings.Contains(exported.Data.URL, excluded) || strings.Contains(exported.Data.Code, excluded) {
			t.Errorf("preference export contains excluded value %q", excluded)
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(exported.Data.Code)
	if err != nil || string(decoded) != "lang=en&redxt_pref_sort=name&theme=dark" {
		t.Fatalf("export code %q decoded to %q, err=%v", exported.Data.Code, decoded, err)
	}

	imported := ts.do(t, http.MethodGet, ts.base+"/server/preferences/sync/import?code="+url.QueryEscape(exported.Data.Code)+"&theme=light", nil, existing)
	if imported.Code != http.StatusOK {
		t.Fatalf("GET preference sync import status = %d, body=%s", imported.Code, imported.Body.String())
	}
	if got := imported.Result().Cookies(); len(got) != 3 {
		t.Fatalf("import cookies = %v, want theme, lang, and app preference", got)
	} else {
		values := make(map[string]string, len(got))
		for _, cookie := range got {
			values[cookie.Name] = cookie.Value
			if cookie.MaxAge != privacyCookieMaxAge || cookie.Path != "/" || cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
				t.Errorf("cookie attributes for %s = %+v", cookie.Name, cookie)
			}
		}
		if values["theme"] != "light" || values["lang"] != "en" || values["redxt_pref_sort"] != "name" {
			t.Errorf("round-trip cookie values = %v", values)
		}
	}
}

func TestPreferenceSyncImportAcceptsEveryDocumentedCodeForm(t *testing.T) {
	ts := newTestServer(t)
	query := "theme=light&lang=fr"
	inputs := []string{
		base64.URLEncoding.EncodeToString([]byte(query)),
		base64.RawURLEncoding.EncodeToString([]byte(query)),
		query,
		"https://host.example/server/preferences/sync/import?" + query,
	}
	for _, input := range inputs {
		request := ts.do(t, http.MethodGet, ts.base+"/server/preferences/sync/import?code="+url.QueryEscape(input), nil, preferenceConsentCookie(t))
		if request.Code != http.StatusOK {
			t.Errorf("import code %q status = %d, body=%s", input, request.Code, request.Body.String())
			continue
		}
		values := map[string]string{}
		for _, cookie := range request.Result().Cookies() {
			values[cookie.Name] = cookie.Value
		}
		if values["theme"] != "light" || values["lang"] != "fr" {
			t.Errorf("import code %q wrote %v", input, values)
		}
	}
}

func TestPreferenceSyncImportIsAdditive(t *testing.T) {
	ts := newTestServer(t)
	request := ts.do(t, http.MethodGet, ts.base+"/server/preferences/sync/import?lang=fr", nil,
		preferenceConsentCookie(t), &http.Cookie{Name: "theme", Value: "dark"}, &http.Cookie{Name: "redxt_pref_sort", Value: "name"})
	if request.Code != http.StatusOK {
		t.Fatalf("additive import status = %d, body=%s", request.Code, request.Body.String())
	}
	cookies := request.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "lang" || cookies[0].Value != "fr" {
		t.Fatalf("additive import cookies = %v, want only lang=fr", cookies)
	}
}

func TestGuestPreferencesAPIReadShapeAndSaveValidation(t *testing.T) {
	ts := newTestServer(t)
	read := ts.do(t, http.MethodGet, ts.base+"/server/preferences", nil, &http.Cookie{Name: "theme", Value: "light"}, &http.Cookie{Name: "lang", Value: "fr"})
	if read.Code != http.StatusOK {
		t.Fatalf("GET guest preferences status = %d, body=%s", read.Code, read.Body.String())
	}
	var response struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(read.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data) != 3 || response.Data["theme"] == nil || response.Data["lang"] == nil || response.Data["prefs"] == nil || response.Data["url"] != nil || response.Data["code"] != nil {
		t.Fatalf("GET guest preferences has wrong fields: %v", response.Data)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	pageRequest.Header.Set("Accept", "application/json")
	pageRequest.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	pageRequest.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	pageResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || pageResponse.Body.String() != read.Body.String() {
		t.Fatalf("Preferences page JSON = %d %s, want paired API response %s", pageResponse.Code, pageResponse.Body.String(), read.Body.String())
	}

	bad := ts.do(t, http.MethodPost, ts.base+"/server/preferences", url.Values{"theme": {"invalid"}})
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("API save with no valid value status = %d, want 400", bad.Code)
	}
	valid := ts.do(t, http.MethodPost, ts.base+"/server/preferences", url.Values{"theme": {"light"}}, preferenceConsentCookie(t))
	if valid.Code != http.StatusOK {
		t.Fatalf("API save with valid value status = %d, body=%s", valid.Code, valid.Body.String())
	}
	jsonRequest := httptest.NewRequest(http.MethodPost, ts.base+"/server/preferences", strings.NewReader(`{"theme":"dark","redxt_pref_sort":"recent"}`))
	jsonRequest.Header.Set("Content-Type", "application/json")
	jsonRequest.AddCookie(preferenceConsentCookie(t))
	jsonSave := httptest.NewRecorder()
	ts.mux.ServeHTTP(jsonSave, jsonRequest)
	if jsonSave.Code != http.StatusOK {
		t.Fatalf("JSON API save status = %d, body=%s", jsonSave.Code, jsonSave.Body.String())
	}
	jsonCookies := map[string]string{}
	for _, cookie := range jsonSave.Result().Cookies() {
		jsonCookies[cookie.Name] = cookie.Value
	}
	if jsonCookies["theme"] != "dark" || jsonCookies["redxt_pref_sort"] != "recent" {
		t.Fatalf("JSON API save cookies = %v", jsonCookies)
	}
}

func TestPreferenceSyncInvalidAndExcludedValuesAreReported(t *testing.T) {
	ts := newTestServer(t)
	query := url.Values{
		"theme": {"purple"}, "lang": {"xx-ZZ"}, "redxt_pref_sort": {"bad value"},
		"cookie_consent": {"true"}, "redxt_build": {"stamp"}, "user_session": {"credential"}, "owner_token": {"credential"},
	}
	response := ts.do(t, http.MethodGet, ts.base+"/server/preferences/sync/import?"+query.Encode(), nil, preferenceConsentCookie(t))
	if response.Code != http.StatusOK {
		t.Fatalf("invalid API import status = %d, body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Data preferenceSyncData `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	wantIgnored := []string{"cookie_consent", "lang", "owner_token", "redxt_build", "redxt_pref_sort", "theme", "user_session"}
	if strings.Join(result.Data.Ignored, ",") != strings.Join(wantIgnored, ",") || len(result.Data.Applied) != 0 {
		t.Fatalf("invalid import result = %+v, want ignored=%v and no writes", result.Data, wantIgnored)
	}
	if got := response.Result().Cookies(); len(got) != 0 {
		t.Fatalf("invalid import wrote cookies: %v", got)
	}
}

func TestPreferenceSyncBadInputsAreIgnoredOnWebAndCodeIsNotAWebPreference(t *testing.T) {
	ts := newTestServer(t)
	for _, path := range []string{"/server/preferences/sync", "/server/preferences/sync?code=bad"} {
		request := ts.do(t, http.MethodPost, path, url.Values{"code": {"invalid"}})
		if request.Code != http.StatusSeeOther || request.Body.Len() != 0 {
			t.Errorf("POST %s status/body = %d/%q, want 303 and no body", path, request.Code, request.Body.String())
		}
	}
	preferences := ts.do(t, http.MethodPost, "/server/preferences", url.Values{"code": {"theme=light"}})
	if preferences.Code != http.StatusSeeOther || len(preferences.Result().Cookies()) != 0 {
		t.Fatalf("code posted to regular preferences was applied: status=%d cookies=%v", preferences.Code, preferences.Result().Cookies())
	}
	for _, unsafe := range []string{"//evil.example", "/\\evil", "https://evil.example/path", "/safe\r\nLocation: https://evil.example"} {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences/sync?redirect="+url.QueryEscape(unsafe), nil)
		if got := ts.handler.preferenceRedirect(request, "/"); got != "/" {
			t.Errorf("unsafe redirect %q resolved to %q", unsafe, got)
		}
	}
}

func TestPreferenceRedirectFollowsDocumentedPrecedenceAndOriginRules(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "http", "http://app.example" }
	cases := []struct {
		name     string
		redirect string
		referer  string
		fallback string
		want     string
	}{
		{name: "explicit local path wins", redirect: "/server/about?from=preferences", referer: "http://app.example/server/help", fallback: "/", want: "/server/about?from=preferences"},
		{name: "same-origin referer is the fallback", referer: "http://app.example/server/help?topic=privacy", fallback: "/", want: "/server/help?topic=privacy"},
		{name: "forbidden save target falls through to referer", redirect: "/server/preferences?theme=dark", referer: "http://app.example/server/help", fallback: "/", want: "/server/help"},
		{name: "external referer is rejected", referer: "https://evil.example/steal", fallback: "/", want: "/"},
		{name: "wrong-scheme referer is rejected", referer: "https://app.example/server/help", fallback: "/", want: "/"},
		{name: "sync post defaults to sync page", fallback: preferenceSyncPath, want: preferenceSyncPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://app.example/server/preferences/sync", nil)
			request.URL.RawQuery = url.Values{"redirect": {tc.redirect}}.Encode()
			if tc.referer != "" {
				request.Header.Set("Referer", tc.referer)
			}
			if got := ts.handler.preferenceRedirect(request, tc.fallback); got != tc.want {
				t.Errorf("preferenceRedirect() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPreferenceSyncCodeDecodingAndInputLimits(t *testing.T) {
	query := "theme=light&lang=fr"
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	for _, input := range []string{code, base64.URLEncoding.EncodeToString([]byte(query)), query, "https://host.example/server/preferences/sync/import?" + query} {
		values, ok := decodePreferenceCode(input)
		if !ok || values.Get("theme") != "light" || values.Get("lang") != "fr" {
			t.Errorf("decodePreferenceCode(%q) = %v, %v", input, values, ok)
		}
	}
	if _, ok := decodePreferenceCode(strings.Repeat("a", 2049)); ok {
		t.Fatal("oversized preference code was accepted")
	}
	values := preferenceSyncInput(url.Values{"theme": {"auto"}}, nil, base64.RawURLEncoding.EncodeToString([]byte("theme=dark&lang=fr")))
	if values.Get("theme") != "auto" || values.Get("lang") != "fr" {
		t.Fatalf("direct request values did not override code values: %v", values)
	}
}

func TestOversizedSyncCodeDoesNotDiscardDirectPreferences(t *testing.T) {
	ts := newTestServer(t)
	consent := preferenceConsentCookie(t)
	oversizedCode := strings.Repeat("a", 2049)
	request := ts.do(t, http.MethodGet, ts.base+"/server/preferences/sync/import?code="+url.QueryEscape(oversizedCode)+"&theme=light", nil, consent)
	if request.Code != http.StatusOK {
		t.Fatalf("oversized-code import status = %d, body=%s", request.Code, request.Body.String())
	}
	var result struct {
		Data preferenceSyncData `json:"data"`
	}
	if err := json.Unmarshal(request.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Data.Applied) != 1 || result.Data.Applied[0] != "theme" || contains(result.Data.Ignored, "code") {
		t.Fatalf("oversized-code import result = %+v, want direct theme applied without code in ignored", result.Data)
	}
	if cookies := request.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != "theme" || cookies[0].Value != "light" {
		t.Fatalf("oversized-code import cookies = %v, want theme=light", cookies)
	}
}

func TestPreferenceSyncConsentGateAndWebRedirect(t *testing.T) {
	ts := newTestServer(t)
	blocked := ts.do(t, http.MethodGet, "/server/preferences/sync/import?theme=light", nil)
	if blocked.Code != http.StatusSeeOther || blocked.Header().Get("Location") != "/?consent_required=1" || blocked.Body.Len() != 0 || len(blocked.Result().Cookies()) != 0 {
		t.Fatalf("blocked import response = status %d, location %q, cookies %v, body %q", blocked.Code, blocked.Header().Get("Location"), blocked.Result().Cookies(), blocked.Body.String())
	}

	consent := preferenceConsentCookie(t)
	form := url.Values{"code": {base64.RawURLEncoding.EncodeToString([]byte("theme=dark&lang=en"))}, "theme": {"light"}}
	request := ts.do(t, http.MethodPost, "/server/preferences/sync?redirect=%2Fserver%2Fabout", form, consent)
	if request.Code != http.StatusSeeOther || request.Header().Get("Location") != "/server/about" || request.Body.Len() != 0 {
		t.Fatalf("web sync import response = status %d, location %q, body %q", request.Code, request.Header().Get("Location"), request.Body.String())
	}
	if len(request.Result().Cookies()) != 2 {
		t.Fatalf("web sync import cookies = %v, want direct theme and code language", request.Result().Cookies())
	}
}

func TestPreferenceSyncPageHasExportAndImportWithoutExtraActions(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "https", "https://public.example" }
	page := ts.do(t, http.MethodGet, "/server/preferences/sync", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET sync page status = %d", page.Code)
	}
	for _, expected := range []string{"https://public.example/server/preferences/sync/import?", `action="/server/preferences/sync"`, `name="code"`, ">Import</button>"} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("sync page is missing %q", expected)
		}
	}
	start := strings.Index(page.Body.String(), `action="/server/preferences/sync"`)
	if start < 0 {
		t.Fatal("sync import form is missing")
	}
	formStart := strings.LastIndex(page.Body.String()[:start], "<form")
	formEnd := strings.Index(page.Body.String()[start:], "</form>")
	if formEnd < 0 {
		t.Fatal("sync import form is not closed")
	}
	if got := strings.Count(page.Body.String()[formStart:start+formEnd], "<button"); got != 1 {
		t.Errorf("sync form has %d buttons, want one Import action", got)
	}
}

func TestPreferenceSyncPagePlainTextNegotiation(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.resolveOrigin = func(*http.Request) (string, string) { return "https", "https://public.example" }
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "URL: https://public.example/server/preferences/sync/import?") || !strings.Contains(response.Body.String(), "Code: ") {
		t.Fatalf("plain-text sync export = status %d, type %q, body %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}
