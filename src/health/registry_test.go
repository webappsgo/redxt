package health

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRegistryValidatesEntries(t *testing.T) {
	if err := Register("bad key", false, func() string { return CheckOK }); err == nil {
		t.Fatal("Register accepted a non-snake-case key")
	}
	if err := Register("registry_nil_probe", false, nil); err == nil {
		t.Fatal("Register accepted a nil probe")
	}
	if err := RegisterStat("registry_bad_stat", nil); err == nil {
		t.Fatal("RegisterStat accepted a nil probe")
	}
	if err := validateRegistryEntry("blocklist_test-feed", true); err != nil {
		t.Fatalf("health registry rejected the documented source ID in a blocklist key: %v", err)
	}
}

func TestRegistryRefreshCachesInRegistrationOrder(t *testing.T) {
	checks := 0
	stats := 0
	if err := Register("registry_first_check", false, func() string {
		checks++
		return CheckDegraded
	}); err != nil {
		t.Fatal(err)
	}
	if err := Register("registry_second_check", true, func() string {
		checks++
		panic("probe panic")
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterStat("registry_first_stat", func() int64 {
		stats++
		return 17
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterStat("registry_second_stat", func() int64 {
		stats++
		return -1
	}); err != nil {
		t.Fatal(err)
	}

	beforeChecks := RegisteredChecks()
	_ = RegisteredStats()
	if checks != 0 || stats != 0 {
		t.Fatal("reading registry snapshots executed probes")
	}
	if len(beforeChecks) < 2 || beforeChecks[len(beforeChecks)-2].Value != CheckError {
		t.Fatalf("unexpected initial check snapshot: %#v", beforeChecks)
	}

	RefreshRegistered()
	gotChecks := RegisteredChecks()
	gotStats := RegisteredStats()
	if checks != 2 || stats != 2 {
		t.Fatalf("probe calls = checks:%d stats:%d, want 2 each", checks, stats)
	}
	if gotChecks[len(gotChecks)-2].Key != "registry_first_check" || gotChecks[len(gotChecks)-2].Value != CheckDegraded {
		t.Fatalf("first registered check = %#v", gotChecks[len(gotChecks)-2])
	}
	lastCheck := gotChecks[len(gotChecks)-1]
	if lastCheck.Key != "registry_second_check" || lastCheck.Value != CheckError || !lastCheck.Critical {
		t.Fatalf("panic check = %#v", lastCheck)
	}
	if gotStats[len(gotStats)-2] != (RegisteredStat{Key: "registry_first_stat", Value: 17}) {
		t.Fatalf("first registered stat = %#v", gotStats[len(gotStats)-2])
	}
	if gotStats[len(gotStats)-1] != (RegisteredStat{Key: "registry_second_stat"}) {
		t.Fatalf("negative stat was not clamped: %#v", gotStats[len(gotStats)-1])
	}
	checksJSON, err := json.Marshal(ChecksInfo{Database: CheckOK, Registered: gotChecks})
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeyOrder(t, string(checksJSON), "database", "registry_first_check", "registry_second_check")
	statsJSON, err := json.Marshal(StatsInfo{RequestsTotal: 3, Registered: gotStats})
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeyOrder(t, string(statsJSON), "requests_total", "registry_first_stat", "registry_second_stat")

	if err := Register("registry_first_check", false, func() string { return CheckOK }); err == nil {
		t.Fatal("Register accepted a duplicate key")
	}
	if err := RegisterStat("registry_first_stat", func() int64 { return 0 }); err == nil {
		t.Fatal("RegisterStat accepted a duplicate key")
	}
}

func assertJSONKeyOrder(t *testing.T, encoded string, keys ...string) {
	t.Helper()
	previous := -1
	for _, key := range keys {
		position := strings.Index(encoded, `"`+key+`"`)
		if position <= previous {
			t.Fatalf("JSON key %q is out of order in %s", key, encoded)
		}
		previous = position
	}
}
