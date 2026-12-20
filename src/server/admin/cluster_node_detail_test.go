package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

func TestClusterNodeDetailUsesFreshTelemetryAndDegradesStaleSections(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	cpuPercent := 25.0
	memoryUsed, memoryTotal := int64(100), int64(200)
	diskUsed, diskTotal := int64(300), int64(400)
	latency := int64(8)
	onion := "node.example.onion"
	node := database.Node{
		ID: "node-a", Hostname: "node-a.example.com", Address: "10.0.0.2",
		State: database.NodeHealthy, LastSeen: now.Add(-time.Second),
		TelemetryAt: now.Add(-time.Second), UptimeSeconds: 42,
		SystemInfo:   database.NodeSystemInfo{CPUPercent: &cpuPercent, MemoryUsedBytes: &memoryUsed, MemoryTotalBytes: &memoryTotal, DiskUsedBytes: &diskUsed, DiskTotalBytes: &diskTotal},
		DatabaseInfo: database.NodeDatabaseInfo{Status: "healthy", LatencyMS: &latency},
		TorInfo:      database.NodeTorInfo{Status: "enabled", OnionAddress: &onion},
	}
	fresh := clusterNodeDetail(node, now)
	if fresh.System.Status != "healthy" || fresh.Database.Status != "healthy" || fresh.Tor.SectionStatus != "healthy" {
		t.Fatalf("fresh section states = system %q, database %q, Tor %q", fresh.System.Status, fresh.Database.Status, fresh.Tor.SectionStatus)
	}
	encoded, err := json.Marshal(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "10.0.0.2") || strings.Contains(string(encoded), `"ip_address"`) {
		t.Fatalf("node detail exposed private address: %s", encoded)
	}
	if fresh.PrivateAddress != "10.0.0.2" {
		t.Fatalf("admin detail private address = %q, want node address", fresh.PrivateAddress)
	}

	node.TelemetryAt = now.Add(-database.HeartbeatTimeout - time.Second)
	stale := clusterNodeDetail(node, now)
	if stale.System.Status != "degraded" || stale.System.CPUPercent != nil || stale.Database.Status != "degraded" || stale.Database.LatencyMS != nil || stale.Tor.Status != "unavailable" || stale.Tor.SectionStatus != "degraded" || stale.Tor.OnionAddress != nil {
		t.Fatalf("stale sections were not degraded and cleared: %+v", stale)
	}
}

func TestClusterNodeMetricsUseLocalizedNumbersSizesAndDurations(t *testing.T) {
	cpu := 25.4
	bytes := int64(2048)
	latency := int64(1234)
	if got := formatClusterFloat(&cpu, "—", "de"); got != "25,4%" {
		t.Errorf("localized CPU percentage = %q, want %q", got, "25,4%")
	}
	if got := formatClusterSize(&bytes, "—", "de"); got != "2 Kilobyte" {
		t.Errorf("localized memory size = %q, want %q", got, "2 Kilobyte")
	}
	if got := formatClusterInt(&latency, "—", "de"); got != "1.234" {
		t.Errorf("localized latency = %q, want %q", got, "1.234")
	}
	if got := formatClusterUptime(90*60, "de"); got != "1 Stunde 30 Minuten" {
		t.Errorf("localized uptime = %q, want %q", got, "1 Stunde 30 Minuten")
	}
}

func TestClusterNodePagesUseLocaleAndUTCDateTimes(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	const nodeID = "node-locale"
	if err := database.Heartbeat(context.Background(), svc.serverDB, database.Node{ID: nodeID, DisplayName: "Locale node"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	const timestamp = "2026-01-05T19:04:07Z"
	if _, err := svc.serverDB.Exec(`UPDATE cluster_nodes SET last_seen = ?, joined_at = ? WHERE node_id = ?`, timestamp, timestamp, nodeID); err != nil {
		t.Fatalf("set cluster timestamps: %v", err)
	}
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept-Language", "de")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, req)
		return response
	}
	wants := []string{`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 14:04:07 EST"}
	for _, path := range []string{h.config.AdminBasePath() + "/nodes", h.config.AdminBasePath() + "/nodes/" + nodeID} {
		response := request(path)
		for _, want := range wants {
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
				t.Fatalf("cluster node page %s missing %q: status=%d body=%s", path, want, response.Code, response.Body.String())
			}
		}
	}
}

func TestClusterNodeDetailDegradesEnabledTorWithoutAddress(t *testing.T) {
	now := time.Now().UTC()
	node := database.Node{ID: "node-b", State: database.NodeHealthy, LastSeen: now, TelemetryAt: now, TorInfo: database.NodeTorInfo{Status: "enabled"}}
	got := clusterNodeDetail(node, now)
	if got.Tor.Status != "enabled" || got.Tor.SectionStatus != "degraded" {
		t.Fatalf("Tor state = %+v, want enabled and degraded", got.Tor)
	}
}
