package admin

import (
	"strings"
	"testing"
)

func TestLogRefreshURLTogglesAndPreservesFilters(t *testing.T) {
	data := logPageData{
		Search: "immutable audit",
		Since:  "2026-12-01T00:00:00Z",
		Until:  "2026-12-30T00:00:00Z",
		Limit:  500,
		Page:   2,
	}
	turnOn := logRefreshURL("/server/administration", "audit", data)
	for _, value := range []string{"limit=500", "q=immutable+audit", "refresh=30", "since=2026-12-01T00%3A00%3A00Z", "until=2026-12-30T00%3A00%3A00Z"} {
		if !strings.Contains(turnOn, value) {
			t.Errorf("auto-refresh activation URL %q does not preserve %q", turnOn, value)
		}
	}
	if strings.Contains(turnOn, "page=") {
		t.Errorf("auto-refresh activation URL retained a stale page: %q", turnOn)
	}

	data.RefreshActive = true
	data.Page = 1
	turnOff := logRefreshURL("/server/administration", "audit", data)
	for _, value := range []string{"limit=500", "q=immutable+audit", "since=2026-12-01T00%3A00%3A00Z", "until=2026-12-30T00%3A00%3A00Z"} {
		if !strings.Contains(turnOff, value) {
			t.Errorf("auto-refresh deactivation URL %q does not preserve %q", turnOff, value)
		}
	}
	if strings.Contains(turnOff, "refresh=") || strings.Contains(turnOff, "page=") {
		t.Errorf("auto-refresh deactivation URL retained refresh or page state: %q", turnOff)
	}
}
