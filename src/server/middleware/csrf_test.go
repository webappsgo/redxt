package middleware

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

const csrfHost = "app.example.test"

func csrfTestSecret() security.Secret {
	return security.Secret{Name: security.SecretCSRF, Value: bytes.Repeat([]byte{0x42}, security.SecretLength), Version: 1}
}

func csrfTestToken(t *testing.T) (security.Secret, string) {
	t.Helper()
	secret := csrfTestSecret()
	token, err := security.NewCSRFToken(secret)
	if err != nil {
		t.Fatal(err)
	}
	return secret, token
}

func csrfOptions(secret security.Secret) CSRFOptions {
	return CSRFOptions{
		InitialSetupPath: "/server/administration/setup",
		Secrets:          func() []security.Secret { return []security.Secret{secret} },
	}
}

func csrfRequest(method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Host = csrfHost
	return req
}

func TestDefaultOptionsUseConfiguredAdminPathForSetupCSRFBypass(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.AdminPath = "control-room"
	opts := DefaultOptions(cfg, nil).CSRF

	for _, tc := range []struct {
		path string
		want bool
	}{
		{path: "/server/control-room/setup", want: false},
		{path: "/server/administration/setup", want: true},
	} {
		if got := CSRFRequired(opts, csrfRequest(http.MethodPost, tc.path)); got != tc.want {
			t.Errorf("CSRFRequired(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDefaultOptionsExemptSignedIdentityCallbacks(t *testing.T) {
	opts := DefaultOptions(config.DefaultConfig(), nil).CSRF
	for _, path := range []string{
		"/server/auth/oidc/corp/backchannel-logout",
		"/server/auth/saml/corp/acs",
		"/server/auth/saml/corp/slo/callback",
	} {
		if CSRFRequired(opts, csrfRequest(http.MethodPost, path)) {
			t.Errorf("CSRFRequired(%q) = true, want signed protocol callback exemption", path)
		}
	}
}

func TestCSRFRequired(t *testing.T) {
	cases := []struct {
		name    string
		request func() *http.Request
		want    bool
	}{
		{"frontend mutation is checked", func() *http.Request { return csrfRequest(http.MethodPost, "/server/records") }, true},
		{"setup token entry is exempt", func() *http.Request { return csrfRequest(http.MethodPost, "/server/administration/setup") }, false},
		{"other setup action is checked", func() *http.Request { return csrfRequest(http.MethodPost, "/server/administration/setup/account") }, true},
		{"get is safe", func() *http.Request { return csrfRequest(http.MethodGet, "/server/records") }, false},
		{"head is safe", func() *http.Request { return csrfRequest(http.MethodHead, "/server/records") }, false},
		{"options is safe", func() *http.Request { return csrfRequest(http.MethodOptions, "/server/records") }, false},
		{"websocket is exempt", func() *http.Request {
			req := csrfRequest(http.MethodPost, "/server/stream")
			req.Header.Set(HeaderUpgrade, SchemeWebSocket)
			return req
		}, false},
		{"backend api is exempt", func() *http.Request { return csrfRequest(http.MethodPost, "/api/v1/public/report") }, false},
		{"bearer authorization is exempt", func() *http.Request {
			req := csrfRequest(http.MethodPost, "/server/records")
			req.Header.Set("Authorization", "Bearer caller-token")
			return req
		}, false},
		{"callback is exempt", func() *http.Request { return csrfRequest(http.MethodPost, "/server/auth/callback") }, false},
		{"dns endpoint is outside frontend", func() *http.Request { return csrfRequest(http.MethodPost, "/dns-query") }, false},
	}
	callbackOpts := CSRFOptions{CrossSiteCallbackPaths: []string{"/server/auth/callback"}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := CSRFOptions{InitialSetupPath: "/server/administration/setup"}
			if tc.name == "callback is exempt" {
				opts = callbackOpts
			}
			if got := CSRFRequired(opts, tc.request()); got != tc.want {
				t.Errorf("CSRFRequired = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCSRFValidation(t *testing.T) {
	secret, token := csrfTestToken(t)
	cases := []struct {
		name       string
		cookie     string
		presented  string
		fetchSite  string
		origin     string
		wantStatus int
		wantReason string
	}{
		{"matching token passes", token, token, "same-origin", "", http.StatusOK, ""},
		{"missing cookie is refused", "", token, "same-origin", "", http.StatusForbidden, "no_cookie"},
		{"invalid signature is refused", "invalid", "invalid", "same-origin", "", http.StatusForbidden, "bad_signature"},
		{"missing field is refused", token, "", "same-origin", "", http.StatusForbidden, "no_field"},
		{"mismatched field is refused", token, "wrong", "same-origin", "", http.StatusForbidden, "mismatch"},
		{"cross site is refused first", token, token, "cross-site", "", http.StatusForbidden, "cross_site"},
		{"foreign origin is refused", token, token, "", "https://evil.example", http.StatusForbidden, "cross_site"},
		{"same origin still needs a token", "", "", "same-origin", "", http.StatusForbidden, "no_cookie"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := csrfRequest(http.MethodPost, "/server/records")
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: DefaultCSRFCookie, Value: tc.cookie})
			}
			if tc.presented != "" {
				req.Header.Set("X-CSRF-Token", tc.presented)
			}
			if tc.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.origin != "" {
				req.Header.Set(HeaderOrigin, tc.origin)
			}
			var gotReason string
			opts := csrfOptions(secret)
			opts.OnFailure = func(_ *http.Request, reason string) { gotReason = reason }
			rec := httptest.NewRecorder()
			CSRF(opts)(okHandler).ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if gotReason != tc.wantReason {
				t.Errorf("failure reason = %q, want %q", gotReason, tc.wantReason)
			}
		})
	}
}

func TestCSRFAcceptsFormFieldAndLeavesBodyAvailable(t *testing.T) {
	secret, token := csrfTestToken(t)
	req := csrfRequest(http.MethodPost, "/server/records")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Body = io.NopCloser(strings.NewReader(DefaultCSRFField + "=" + token + "&title=hello"))
	req.AddCookie(&http.Cookie{Name: DefaultCSRFCookie, Value: token})
	seen := ""
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.PostFormValue("title")
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	CSRF(csrfOptions(secret))(handler).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || seen != "hello" {
		t.Fatalf("status=%d title=%q, want 200 and preserved form data", rec.Code, seen)
	}
}

func TestCSRFAcceptsMultipartFieldWithoutConsumingUpload(t *testing.T) {
	secret, token := csrfTestToken(t)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField(DefaultCSRFField, token); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", "image.iso")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(file, strings.Repeat("image-data", 1024)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := csrfRequest(http.MethodPost, "/server/administration/boot-assets/add")
	req.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(&http.Cookie{Name: DefaultCSRFCookie, Value: token})
	var fileBytes int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reader, readErr := r.MultipartReader()
		if readErr != nil {
			t.Errorf("MultipartReader: %v", readErr)
			return
		}
		for {
			part, partErr := reader.NextPart()
			if partErr == io.EOF {
				break
			}
			if partErr != nil {
				t.Errorf("NextPart: %v", partErr)
				return
			}
			if part.FormName() == "file" {
				fileBytes, partErr = io.Copy(io.Discard, part)
				if partErr != nil {
					t.Errorf("copy upload: %v", partErr)
					return
				}
			} else if _, partErr = io.Copy(io.Discard, part); partErr != nil {
				t.Errorf("copy field: %v", partErr)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	CSRF(csrfOptions(secret))(handler).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || fileBytes != int64(len("image-data")*1024) {
		t.Fatalf("status=%d upload_size=%d", rec.Code, fileBytes)
	}
}

func TestCSRFFailureDoesNotExposeReason(t *testing.T) {
	secret, _ := csrfTestToken(t)
	req := csrfRequest(http.MethodPost, "/server/records")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	CSRF(csrfOptions(secret))(okHandler).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if !strings.Contains(rec.Body.String(), `"error": "CSRF_FAILED"`) || !strings.Contains(rec.Body.String(), "CSRF token validation failed") {
		t.Fatalf("response = %q, want the canonical CSRF_FAILED error", rec.Body.String())
	}
	for _, probe := range []string{"no_cookie", "bad_signature", "mismatch", DefaultCSRFCookie} {
		if strings.Contains(strings.ToLower(rec.Body.String()), strings.ToLower(probe)) {
			t.Errorf("body %q exposes internal probe %q", rec.Body.String(), probe)
		}
	}
}

func TestCSRFRejectionNegotiatesPlainTextAndHTML(t *testing.T) {
	for _, tc := range []struct {
		name        string
		accept      string
		contentType string
		body        string
	}{
		{name: "plain text", accept: "text/plain", contentType: "text/plain; charset=utf-8", body: "CSRF token validation failed\n"},
		{name: "html fallback", accept: "text/html", contentType: "text/html; charset=utf-8", body: "403 Forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := csrfRequest(http.MethodPost, "/server/records")
			req.Header.Set("Accept", tc.accept)
			rec := httptest.NewRecorder()
			CSRF(CSRFOptions{})(okHandler).ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != tc.contentType || !strings.Contains(rec.Body.String(), tc.body) {
				t.Fatalf("response = %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestCSRFTokenRemainsValidDuringSecretGrace(t *testing.T) {
	previous := csrfTestSecret()
	previous.Version = 1
	previous.ExpiresAt = time.Now().Add(time.Minute)
	token, err := security.NewCSRFToken(previous)
	if err != nil {
		t.Fatal(err)
	}
	current := csrfTestSecret()
	current.Value = bytes.Repeat([]byte{0x24}, security.SecretLength)
	current.Version = 2
	opts := CSRFOptions{Secrets: func() []security.Secret { return []security.Secret{current, previous} }}
	req := csrfRequest(http.MethodPost, "/server/records")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", token)
	req.AddCookie(&http.Cookie{Name: DefaultCSRFCookie, Value: token})
	rec := httptest.NewRecorder()
	CSRF(opts)(okHandler).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("grace-period token status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestCSRFSecretsReturnsEveryUnexpiredPriorVersion(t *testing.T) {
	db, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	initial, err := security.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureSecret(ctx, db, security.SecretCSRF, func() (string, error) { return initial, nil }); err != nil {
		t.Fatalf("EnsureSecret: %v", err)
	}
	for range 2 {
		if err := database.RotateSecret(ctx, db, security.SecretCSRF, security.GenerateSecret, time.Hour); err != nil {
			t.Fatalf("RotateSecret: %v", err)
		}
	}
	secrets := CSRFSecrets(db, time.Now())
	if len(secrets) != 3 {
		t.Fatalf("got %d current/grace secrets, want 3", len(secrets))
	}
	for index, wantVersion := range []int{3, 2, 1} {
		if secrets[index].Version != wantVersion {
			t.Errorf("secrets[%d].Version = %d, want %d", index, secrets[index].Version, wantVersion)
		}
	}
}
