package admin

import (
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestCustomDomainAuditPageUsesAdminLocaleAndUTCDateTime(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 1, 5, 19, 4, 7, 0, time.UTC)
	views := customDomainAuditPageViews([]model.AuditEntry{{Event: "verified", CreatedAt: createdAt}}, "de", zone, "auto", "auto")
	if len(views) != 1 {
		t.Fatalf("custom domain audit views = %d, want 1", len(views))
	}
	if views[0].CreatedAtDisplay != "05.01.2026 14:04:07 EST" {
		t.Fatalf("localized audit timestamp = %q", views[0].CreatedAtDisplay)
	}
	if views[0].CreatedAtRFC3339 != "2026-01-05T19:04:07Z" {
		t.Fatalf("audit machine timestamp = %q", views[0].CreatedAtRFC3339)
	}
}
