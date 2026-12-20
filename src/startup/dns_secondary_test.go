package startup

import (
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestSecondaryZoneTransferDueUsesSOARefreshAndRetry(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	zone := model.Zone{Refresh: 3600, Retry: 600}
	if !secondaryZoneTransferDue(zone, store.SecondaryTransferState{}, now) {
		t.Fatal("secondary without transfer history was not due")
	}
	lastSuccess := now.Add(-time.Hour)
	state := store.SecondaryTransferState{LastAttemptAt: &lastSuccess, LastSuccessAt: &lastSuccess}
	if !secondaryZoneTransferDue(zone, state, now) {
		t.Fatal("secondary at its SOA refresh boundary was not due")
	}
	beforeRefresh := now.Add(-time.Second)
	state.LastSuccessAt = &beforeRefresh
	if secondaryZoneTransferDue(zone, state, now) {
		t.Fatal("secondary refreshed before its SOA refresh interval")
	}
	failedAt := now.Add(-time.Minute)
	state.LastSuccessAt = nil
	state.LastAttemptAt = &failedAt
	if secondaryZoneTransferDue(zone, state, now) {
		t.Fatal("failed secondary transfer ignored the SOA retry interval")
	}
	if !secondaryZoneTransferDue(zone, state, now.Add(10*time.Minute)) {
		t.Fatal("failed secondary transfer was not retried at the SOA retry boundary")
	}
}

func TestSecondaryRRDataPreservesTXTWhitespace(t *testing.T) {
	rr := `txt.example.test. 300 IN TXT "two  spaces and   three"`
	rdata, ok := secondaryRRData(rr)
	if !ok || rdata != `"two  spaces and   three"` {
		t.Fatalf("secondaryRRData = %q, %t", rdata, ok)
	}
}
