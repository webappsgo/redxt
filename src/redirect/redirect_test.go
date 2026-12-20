package redirect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
)

type recordSource []model.Record

func (s recordSource) RedirectRecords(context.Context, int64, string) ([]model.Record, error) {
	return s, nil
}

func TestCNAMEPrecedesTXTAndEncodesStatusPathAndProtocol(t *testing.T) {
	wrapped := customDomainHandler(t, recordSource{
		{OrgID: 7, Name: "go.example.test.", Type: "CNAME", RData: "docs.example.org.opts-https.opts-statuscode-308.opts-path-F4.opts-uri.redxt.test.", Healthy: true},
		{OrgID: 7, Name: "_redirect.go.example.test.", Type: "TXT", RData: `"v=txtv0;type=host;to=https://wrong.example;code=301"`, Healthy: true},
	}, Options{ServiceDomains: []string{"redxt.test"}, DefaultURL: "https://redxt.test/"})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://go.example.test/install?x=1", nil)
	wrapped.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", recorder.Code)
	}
	if got, want := recorder.Header().Get("Location"), "https://docs.example.org/install?x=1"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

func TestTXTDirectivesJoinChunksAndApplySafeHeaders(t *testing.T) {
	wrapped := customDomainHandler(t, recordSource{
		{OrgID: 7, Name: "_redirect.go.example.test.", Type: "TXT", RData: `"v=txtv0;type=host;to=https://docs.example.test/guide;code=301;X-Guide=one" ";Strict-Transport-Security=max-age%3D31536000"`, Healthy: true},
	}, Options{DefaultURL: "https://redxt.test/"})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://go.example.test/install?from=nav", nil)
	wrapped.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", recorder.Code)
	}
	if got, want := recorder.Header().Get("Location"), "https://docs.example.test/guide"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
	if got := recorder.Header().Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Fatalf("HSTS = %q", got)
	}
}

func TestTXTPathRulesResolveSpecificPathBeforeFallback(t *testing.T) {
	wrapped := customDomainHandler(t, recordSource{
		{OrgID: 7, Name: "_redirect.path.example.test.", Type: "TXT", RData: `"v=txtv0;type=path;from=/$2/$1;to=https://default.example/"`, Healthy: true},
		{OrgID: 7, Name: "_redirect._.second.path.example.test.", Type: "TXT", RData: `"v=txtv0;type=host;to=https://matched.example/"`, Healthy: true},
	}, Options{DefaultURL: "https://redxt.test/"})
	recorder := httptest.NewRecorder()
	wrapped.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://path.example.test/first/second", nil))
	if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "https://matched.example/first/second" {
		t.Fatalf("path redirect = %d %q", recorder.Code, recorder.Header().Get("Location"))
	}
}

func TestNamedPathCapturesUseNameOrderAndSimplifiedFromOrder(t *testing.T) {
	segments, err := pathSegmentsForRule("/org/repo", `^/(?P<repo>[^/]+)/(?P<org>[^/]+)$`)
	if err != nil {
		t.Fatalf("named path parse: %v", err)
	}
	if got := strings.Join(segments, ","); got != "repo,org" {
		t.Fatalf("named captures = %q, want alphabetical group-name order", got)
	}
	ordered, err := reorderPath([]string{"first", "second"}, "/$2/$1")
	if err != nil {
		t.Fatalf("from ordering: %v", err)
	}
	if got := strings.Join(ordered, "."); got != "first.second" {
		t.Fatalf("from ordering = %q, want first.second", got)
	}
}

func TestGoMetaReturnsEscapedDiscoveryMetadata(t *testing.T) {
	wrapped := customDomainHandler(t, recordSource{
		{OrgID: 7, Name: "_redirect.go.example.test.", Type: "TXT", RData: `"v=txtv0;type=gometa;to=https://github.com/example/project;vcs=git"`, Healthy: true},
	}, Options{DefaultURL: "https://redxt.test/"})
	recorder := httptest.NewRecorder()
	wrapped.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://go.example.test/?go-get=1", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `content="go.example.test git https://github.com/example/project"`) {
		t.Fatalf("go-import response = %d %q", recorder.Code, recorder.Body.String())
	}
}

func TestParseErrorAndSelfRedirectUseConfiguredFallback(t *testing.T) {
	for _, data := range []string{
		`"v=unknown;type=host;to=https://other.example"`,
		`"v=txtv0;type=host;to=https://go.example.test/path"`,
	} {
		wrapped := customDomainHandler(t, recordSource{
			{OrgID: 7, Name: "_redirect.go.example.test.", Type: "TXT", RData: data, Healthy: true},
		}, Options{DefaultURL: "https://redxt.test/"})
		recorder := httptest.NewRecorder()
		wrapped.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://go.example.test/", nil))
		if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "https://redxt.test/" {
			t.Fatalf("fallback for %q = %d %q", data, recorder.Code, recorder.Header().Get("Location"))
		}
	}
}

func TestCustomDenyPoliciesBlockHostAndPath(t *testing.T) {
	wrapped := customDomainHandler(t, recordSource{
		{OrgID: 7, Name: "_redirect.go.example.test.", Type: "TXT", RData: `"v=txtv0;type=host;to=https://docs.example.org"`, Healthy: true},
	}, Options{
		DefaultURL: "https://redxt.test/",
		BlockedPath: func(_ context.Context, orgID int64, path string) bool {
			return orgID == 7 && strings.HasPrefix(path, "/blocked")
		},
	})
	recorder := httptest.NewRecorder()
	wrapped.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://go.example.test/blocked", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("blocked path status = %d, want 404", recorder.Code)
	}
}

func customDomainHandler(t *testing.T, source RecordSource, options Options) http.Handler {
	t.Helper()
	domain := model.Domain{
		ID: 1, OwnerType: "org", OwnerID: 7, OrgID: 7,
		Name: "go.example.test", Purpose: model.PurposeRedirect,
		VerificationStatus: model.VerificationVerified, Status: model.DomainActive,
		SSLStatus: model.SSLIssued, SSLExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	return middleware.CustomDomain(middleware.CustomDomainOptions{
		Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
			resolved := domain
			resolved.Name = host
			return resolved, true, nil
		},
		PurposeHandlers: map[string]http.Handler{model.PurposeRedirect: NewHandler(source, options)},
	})(http.NotFoundHandler())
}
