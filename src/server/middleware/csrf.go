package middleware

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/urlvars"
)

// CSRF request identifiers.
const (
	// HeaderReferer is the fallback origin source when Origin is absent.
	HeaderReferer = "Referer"
	// HeaderUpgrade carries the WebSocket upgrade request.
	HeaderUpgrade = "Upgrade"
	// DefaultCSRFCookie is the double-submit cookie name.
	DefaultCSRFCookie = "redxt_csrf"
	// DefaultCSRFField is the hidden form field carrying the token, used
	// by every no-JavaScript form in the admin panel.
	DefaultCSRFField = "csrf_token"
	// SchemeWebSocket is the Upgrade value that identifies a WebSocket
	// handshake.
	SchemeWebSocket = "websocket"
)

// csrfSafeMethods are the methods that never change state and therefore
// never require a token.
var csrfSafeMethods = []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace}

// csrfHeaderNames are the headers a client may carry the double-submit
// token in, in priority order.
var csrfHeaderNames = []string{urlvars.HeaderCSRFToken}

// CSRFOptions configures the PART 16 CSRF stage.
type CSRFOptions struct {
	// InitialSetupPath is the exact admin setup route whose one-time
	// setup token replaces the CSRF token on its first POST.
	InitialSetupPath string

	// CrossSiteCallbackPaths are frontend protocol callbacks declared by IDEA.md.
	CrossSiteCallbackPaths []string

	// CookieName is the double-submit cookie. Empty selects
	// DefaultCSRFCookie.
	CookieName string

	// HeaderNames overrides the token header. Empty selects X-CSRF-Token.
	HeaderNames []string

	// FieldName is the form field carrying the token. Empty selects
	// DefaultCSRFField.
	FieldName string

	// SelfOrigin returns this server's own origin for the request, used
	// to classify Origin and Referer as same-site. Nil derives it from
	// the request scheme and Host.
	SelfOrigin func(*http.Request) string
	// Secrets returns the current CSRF secret and any still-valid prior secret.
	Secrets func() []security.Secret
	// OnFailure records the sanitized failure reason for the security log.
	OnFailure func(*http.Request, string)
	// RenderFailure writes the negotiated frontend error response.
	RenderFailure func(http.ResponseWriter, *http.Request)
}

// CSRF applies the frontend form-token and request-origin checks.
func CSRF(opts CSRFOptions) Middleware {
	cookieName := firstNonEmpty(opts.CookieName, DefaultCSRFCookie)
	fieldName := firstNonEmpty(opts.FieldName, DefaultCSRFField)
	headerNames := opts.HeaderNames
	if len(headerNames) == 0 {
		headerNames = csrfHeaderNames
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !CSRFRequired(opts, req) {
				next.ServeHTTP(w, req)
				return
			}
			if reason := csrfCrossSiteReason(opts, req); reason != "" {
				rejectCSRF(w, req, opts, reason)
				return
			}

			cookie, err := req.Cookie(cookieName)
			if err != nil || cookie.Value == "" {
				rejectCSRF(w, req, opts, "no_cookie")
				return
			}
			if opts.Secrets == nil || !security.VerifyCSRFToken(opts.Secrets(), cookie.Value, time.Now()) {
				rejectCSRF(w, req, opts, "bad_signature")
				return
			}
			presented := csrfPresentedToken(req, headerNames, fieldName)
			if presented == "" {
				rejectCSRF(w, req, opts, "no_field")
				return
			}
			if subtle.ConstantTimeCompare([]byte(presented), []byte(cookie.Value)) != 1 {
				rejectCSRF(w, req, opts, "mismatch")
				return
			}

			next.ServeHTTP(w, req)
		})
	}
}

// CSRFRequired reports whether a request must present a valid CSRF
// token. It is exported so a handler that consumes the request body
// itself can apply the same decision without re-deriving the rules.
func CSRFRequired(opts CSRFOptions, req *http.Request) bool {
	if req == nil {
		return false
	}
	if isInitialSetupTokenPost(opts, req) {
		return false
	}
	for _, method := range csrfSafeMethods {
		if req.Method == method {
			return false
		}
	}
	if isWebSocketUpgrade(req) {
		return false
	}
	// CSRF is frontend-only. API routes are never checked, including public
	// API operations; frontend forms remain protected even for guests.
	if strings.HasPrefix(req.URL.Path, "/api/") {
		return false
	}
	if matchesAnyPath(req.URL.Path, opts.CrossSiteCallbackPaths) {
		return false
	}
	if !isFrontendPath(req.URL.Path) {
		return false
	}
	if strings.TrimSpace(req.Header.Get("Authorization")) != "" {
		return false
	}
	return true
}

func isInitialSetupTokenPost(opts CSRFOptions, req *http.Request) bool {
	return req.Method == http.MethodPost && opts.InitialSetupPath != "" && req.URL.Path == opts.InitialSetupPath
}

// isFrontendPath limits validation to the server-rendered form surface.
// DNS, GraphQL, compatibility, and other backend protocols are outside
// the browser-form CSRF boundary even when they use a state-changing verb.
func isFrontendPath(path string) bool {
	return path == "/" || path == "/contact" || path == "/security/report" || path == "/preferences" ||
		path == "/users" || strings.HasPrefix(path, "/users/") ||
		path == "/orgs" || strings.HasPrefix(path, "/orgs/") ||
		path == "/server" || strings.HasPrefix(path, "/server/")
}

// isWebSocketUpgrade reports whether the request is a WebSocket
// handshake, which performs its own origin validation.
func isWebSocketUpgrade(req *http.Request) bool {
	return equalFold(req.Header.Get(HeaderUpgrade), SchemeWebSocket)
}

func csrfCrossSiteReason(opts CSRFOptions, req *http.Request) string {
	fetchSite := strings.TrimSpace(req.Header.Get("Sec-Fetch-Site"))
	if equalFold(fetchSite, "cross-site") {
		return "cross_site"
	}
	if fetchSite != "" {
		return ""
	}
	origin := strings.TrimSpace(req.Header.Get(HeaderOrigin))
	if origin == "" {
		origin = strings.TrimSpace(req.Header.Get(HeaderReferer))
	} else if equalFold(origin, "null") {
		return ""
	}
	if origin == "" {
		return ""
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return "cross_site"
	}
	self := ""
	if opts.SelfOrigin != nil {
		self = opts.SelfOrigin(req)
	} else if req.Host != "" {
		self = requestScheme(req) + "://" + req.Host
	}
	selfURL, err := url.Parse(self)
	if err != nil || selfURL.Host == "" || !equalFold(parsed.Host, selfURL.Host) {
		return "cross_site"
	}
	return ""
}

// csrfPresentedToken returns the token the client supplied, preferring
// the headers so a JSON request body is never consumed.
//
// The form field is read only for an urlencoded body, and through
// PostFormValue, which caches the parsed form on the request: the
// handler downstream still sees its own form values. For multipart forms,
// only the bounded prefix containing the first hidden token field is
// captured and replayed, so the upload body remains available downstream.
func csrfPresentedToken(req *http.Request, headerNames []string, fieldName string) string {
	for _, name := range headerNames {
		if value := strings.TrimSpace(req.Header.Get(name)); value != "" {
			return value
		}
	}
	contentType, params, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if equalFold(contentType, "application/x-www-form-urlencoded") {
		return strings.TrimSpace(req.PostFormValue(fieldName))
	}
	if equalFold(contentType, "multipart/form-data") && params["boundary"] != "" {
		return csrfMultipartField(req, fieldName)
	}
	return ""
}

const maxCSRFMultipartPrefix = 64 << 10

var errCSRFMultipartPrefixTooLarge = errors.New("middleware: multipart CSRF prefix exceeds size limit")

type csrfCaptureBody struct {
	source   io.ReadCloser
	captured bytes.Buffer
}

func (b *csrfCaptureBody) Read(p []byte) (int, error) {
	remaining := maxCSRFMultipartPrefix - b.captured.Len()
	if remaining <= 0 {
		return 0, errCSRFMultipartPrefixTooLarge
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	n, err := b.source.Read(p)
	if n > 0 {
		_, _ = b.captured.Write(p[:n])
	}
	return n, err
}

func (b *csrfCaptureBody) Close() error {
	return b.source.Close()
}

type csrfReplayBody struct {
	io.Reader
	io.Closer
}

func csrfMultipartField(req *http.Request, fieldName string) string {
	if req.Body == nil {
		return ""
	}
	original := req.Body
	capture := &csrfCaptureBody{source: original}
	req.Body = capture
	_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		req.Body = &csrfReplayBody{Reader: io.MultiReader(bytes.NewReader(capture.captured.Bytes()), original), Closer: original}
		return ""
	}
	reader := multipart.NewReader(capture, params["boundary"])
	part, err := reader.NextPart()
	if err != nil || part.FormName() != fieldName || part.FileName() != "" {
		req.Body = &csrfReplayBody{Reader: io.MultiReader(bytes.NewReader(capture.captured.Bytes()), original), Closer: original}
		return ""
	}
	value, readErr := io.ReadAll(io.LimitReader(part, maxCSRFMultipartPrefix+1))
	req.Body = &csrfReplayBody{Reader: io.MultiReader(bytes.NewReader(capture.captured.Bytes()), original), Closer: original}
	if readErr != nil || len(value) > maxCSRFMultipartPrefix {
		return ""
	}
	return strings.TrimSpace(string(value))
}

// rejectCSRF writes the negotiated frontend error and records its reason.
func rejectCSRF(w http.ResponseWriter, req *http.Request, opts CSRFOptions, reason string) {
	if opts.OnFailure != nil {
		opts.OnFailure(req, reason)
	}
	if opts.RenderFailure != nil {
		opts.RenderFailure(w, req)
		return
	}
	if httputil.NegotiateFrontend(req) == httputil.FormatJSON {
		_ = apierror.SendErrorCode(w, apierror.CodeCSRFFailed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if httputil.NegotiateFrontend(req) == httputil.FormatHTML {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>403 Forbidden</title><main><h1>403 Forbidden</h1><p>CSRF token validation failed</p><p>Reload the page and submit again.</p><a href=\"/\">Home</a></main></html>")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, "CSRF token validation failed\n")
}
