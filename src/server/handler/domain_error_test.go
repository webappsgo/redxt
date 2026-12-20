package handler

import (
	"testing"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

func TestDomainLimitUsesDomainSpecificClientError(t *testing.T) {
	got := translate(service.ErrDomainLimit)
	if got.Code != apierror.CodeDomainLimit || got.HTTPStatusCode != 400 || got.Message != "Max domains limit reached" {
		t.Fatalf("translated domain limit = %+v, want DOMAIN_LIMIT 400", got)
	}
	if forbidden := translate(service.ErrQuotaExceeded); forbidden.Code != apierror.CodeForbidden {
		t.Fatalf("other configured quotas map to %q, want %q", forbidden.Code, apierror.CodeForbidden)
	}
}
