package logging

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestSyslogDialTargetAppliesTransportDefaults(t *testing.T) {
	for _, test := range []struct {
		transport string
		want      string
	}{
		{transport: "udp", want: "514"},
		{transport: "tcp", want: "514"},
		{transport: "tls", want: "6514"},
	} {
		network, address, host, err := syslogDialTarget("logs.example.com", test.transport)
		if err != nil {
			t.Fatalf("transport %s: %v", test.transport, err)
		}
		if network == "" || address != net.JoinHostPort("logs.example.com", test.want) || host != "logs.example.com" {
			t.Errorf("transport %s got (%q, %q, %q)", test.transport, network, address, host)
		}
	}
	if _, _, _, err := syslogDialTarget("/run/collector.sock", "tls"); err == nil {
		t.Fatal("TLS Unix socket was accepted")
	}
}

func TestRemoteSyslogRFC5424AndSeverity(t *testing.T) {
	event := syslogMessage{at: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC), level: 4, category: "security", line: `token="secret"`}
	line := renderRemoteSyslog(config.SyslogLog{Facility: "user", AppName: "redxt"}, "node1", event)
	if !strings.HasPrefix(line, "<12>1 2026-12-28T12:00:00Z node1 redxt ") {
		t.Fatalf("unexpected RFC 5424 prefix: %q", line)
	}
	if !strings.Contains(line, `[redxt category="security"] token="secret"`) {
		t.Fatalf("unexpected structured data or message: %q", line)
	}
	if syslogSeverityFromLevel(-4) != 7 || syslogSeverityFromLevel(0) != 6 || syslogSeverityFromLevel(4) != 4 || syslogSeverityFromLevel(8) != 3 {
		t.Fatal("application levels do not map to RFC 5424 severities")
	}
	if got := escapeSyslogSD(`a\b"c]d`); got != `a\\b\"c\]d` {
		t.Fatalf("structured data escaping = %q", got)
	}
}

func TestRemoteSyslogTCPUsesOctetCounting(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() {
		if err := left.Close(); err != nil {
			t.Errorf("close left pipe: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := right.Close(); err != nil {
			t.Errorf("close right pipe: %v", err)
		}
	})
	message := "<14>1 test"
	result := make(chan error, 1)
	go func() { result <- writeRemoteSyslog(left, "tcp", message) }()
	reader := bufio.NewReader(right)
	prefix, err := reader.ReadString(' ')
	if err != nil {
		t.Fatal(err)
	}
	length, err := strconv.Atoi(strings.TrimSpace(prefix))
	if err != nil || length != len(message) {
		t.Fatalf("octet count = %q", prefix)
	}
	frame := make([]byte, length)
	if _, err := io.ReadFull(reader, frame); err != nil {
		t.Fatal(err)
	}
	if string(frame) != message || prefix+string(frame) != fmt.Sprintf("%d %s", len(message), message) {
		t.Fatalf("frame = %q %q", prefix, frame)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestSyslogSinkDeliversAsynchronouslyAndHonorsDebugSwitch(t *testing.T) {
	collector, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := collector.Close(); err != nil {
			t.Errorf("close collector: %v", err)
		}
	})
	cfg := config.SyslogLog{
		Enabled: true, Address: collector.LocalAddr().String(), Transport: "udp",
		AppName: "redxt", Facility: "user",
	}
	sink, err := newSyslogSink(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	logger := &Logger{remoteSyslog: sink, debug: true}
	if err := collector.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	logger.Log(context.TODO(), -4, "debug event")
	buffer := make([]byte, 4096)
	if _, _, err := collector.ReadFrom(buffer); err == nil {
		t.Fatal("debug event was forwarded while the switch was off")
	}
	logger.syslogForwardDebug = true
	logger.Log(context.TODO(), -4, "debug event")
	_ = collector.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := collector.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buffer[:n]), "debug event") {
		t.Fatalf("collector received %q", buffer[:n])
	}
	if err := logger.Close(); err != nil {
		t.Errorf("close logger: %v", err)
	}
}

func TestSyslogQueueDropIsReportedToMetricObserver(t *testing.T) {
	sink := &syslogSink{
		config: config.SyslogLog{Facility: "user", AppName: "redxt"},
		queue:  make(chan syslogMessage, 1), warnings: make(chan error, 1), stop: make(chan struct{}),
	}
	sink.queue <- syslogMessage{line: "queued"}
	logger := &Logger{remoteSyslog: sink}
	var observed uint64
	logger.SetRemoteSyslogDropObserver(func(delta uint64) { observed += delta })
	logger.forwardSyslog("server", time.Now(), 0, "dropped")
	if observed != 1 || logger.RemoteSyslogDropped() != 1 {
		t.Fatalf("observer saw %d drops, sink counted %d", observed, logger.RemoteSyslogDropped())
	}
}

func TestRemoteLogRedactsSensitiveFieldsAndConfiguredSecrets(t *testing.T) {
	line := `GET /?api_token=url-secret&ok=yes authorization: Bearer header-secret password="field-secret" configured-value`
	got := redactRemoteLogLine(line, []string{"configured-value"})
	for _, want := range []string{"api_token=xxxxx", "authorization: Bearer xxxxx", `password="xxxxx"`, "xxxxx"} {
		if !strings.Contains(got, want) {
			t.Errorf("redacted line %q does not contain %q", got, want)
		}
	}
	for _, secret := range []string{"url-secret", "header-secret", "field-secret", "configured-value"} {
		if strings.Contains(got, secret) {
			t.Errorf("redacted line retains %q: %q", secret, got)
		}
	}
}

func TestLokiSinkPushesLowCardinalityJSONAndCredentials(t *testing.T) {
	requests := make(chan *http.Request, 1)
	bodies := make(chan lokiPush, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body lokiPush
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Errorf("decode push: %v", err)
		}
		requests <- req.Clone(context.Background())
		bodies <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	cfg := config.RemoteLoki{
		Enabled: true, URL: server.URL + "/loki/api/v1/push", Tenant: "tenant-a",
		Token: config.LokiToken{Push: "loki-secret"}, Environment: "test",
	}
	sink, err := newLokiSink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sink.enqueue(lokiMessage{at: time.Unix(10, 20), level: "info", line: "hello"})
	var req *http.Request
	select {
	case req = <-requests:
	case <-time.After(3 * time.Second):
		sink.Close()
		t.Fatal("Loki push did not arrive")
	}
	body := <-bodies
	if req.Header.Get("Authorization") != "Bearer loki-secret" || req.Header.Get("X-Scope-OrgID") != "tenant-a" {
		t.Fatalf("unexpected auth headers: %#v", req.Header)
	}
	if len(body.Streams) != 1 || body.Streams[0].Labels["service"] != "redxt" || body.Streams[0].Labels["environment"] != "test" || body.Streams[0].Labels["level"] != "info" {
		t.Fatalf("unexpected stream labels: %#v", body.Streams)
	}
	if len(body.Streams[0].Labels) != 3 || body.Streams[0].Values[0][0] != "10000000020" || body.Streams[0].Values[0][1] != "hello" {
		t.Fatalf("unexpected Loki values: %#v", body.Streams[0])
	}
	deadline := time.Now().Add(time.Second)
	for sink.Status().State == "sending" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if status := sink.Status(); status.State != "idle" || status.LastSuccessAt == nil || status.LastFailureCode != nil {
		t.Fatalf("unexpected delivery status: %#v", status)
	}
	sink.Close()
}

func TestLokiSinkSupportsBasicAuthentication(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		username, password, ok := req.BasicAuth()
		if !ok {
			t.Error("Loki request has no Basic credentials")
		}
		received <- username + ":" + password
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	sink, err := newLokiSink(config.RemoteLoki{
		Enabled: true, URL: server.URL + "/loki/api/v1/push",
		Username: "loki-user", Password: "loki-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	sink.enqueue(lokiMessage{at: time.Now(), level: "info", line: "hello"})
	select {
	case got := <-received:
		if got != "loki-user:loki-password" {
			t.Fatalf("Basic credentials = %q", got)
		}
	case <-time.After(3 * time.Second):
		sink.Close()
		t.Fatal("Loki push did not arrive")
	}
	sink.Close()
}
