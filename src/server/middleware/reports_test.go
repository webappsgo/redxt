package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestPublicReportsAllowlistAndNeverEcho(t *testing.T) {
	var captured []acceptedReport
	var capturedIP string
	handler := PublicReports(PublicReportOptions{
		CurrentConfig: func() config.WebReports { return config.WebReports{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10} },
		ClientIP:      func(*http.Request) string { return "203.0.113.7" },
		Log: func(_ bool, _ string, ip, _ string, route, reportType string, fields map[string]any) {
			capturedIP = ip
			captured = append(captured, acceptedReport{route: route, typeName: reportType, fields: fields})
		},
	})
	body := `[{"type":"csp-violation","age":0,"url":"https://app.example.test/page?token=secret","user_agent":"test-agent","body":{"blockedURL":"https://evil.example/script.js?key=secret","effectiveDirective":"script-src","sample":"sample text","unknown":"must-drop"},"unknown":"must-drop"}]`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(body))
	req.SetPathValue("name", "csp")
	req.Header.Set("Content-Type", "application/reports+json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("report response = %d %q, want empty 204", rec.Code, rec.Body.String())
	}
	if capturedIP != "203.0.113.7" || len(captured) != 1 || captured[0].typeName != "csp-violation" {
		t.Fatalf("captured reports = %#v, ip=%q", captured, capturedIP)
	}
	fields := captured[0].fields
	if _, ok := fields["unknown"]; ok {
		t.Fatalf("unknown report field survived allow-list: %#v", fields)
	}
	if strings.Contains(fields["url"].(string), "?") {
		t.Fatalf("report URL query was not removed: %#v", fields["url"])
	}
	nested := fields["body"].(map[string]any)
	if _, ok := nested["unknown"]; ok {
		t.Fatalf("unknown body field survived allow-list: %#v", nested)
	}
	if strings.Contains(nested["blockedURL"].(string), "?") {
		t.Fatalf("blocked URL query was not removed: %#v", nested["blockedURL"])
	}
}

func TestPublicReportsStatusesAndSharedTokenBucket(t *testing.T) {
	now := time.Unix(1000, 0)
	handler := PublicReports(PublicReportOptions{
		CurrentConfig: func() config.WebReports { return config.WebReports{RateLimitPerMinute: 60, RateLimitPerIPBurst: 2} },
		ClientIP:      func(*http.Request) string { return "192.0.2.8" },
		Now:           func() time.Time { return now },
	})
	request := func(method, name, contentType string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/reports/"+name, strings.NewReader("not json"))
		req.SetPathValue("name", name)
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if got := request(http.MethodPost, "unknown", "application/reports+json"); got.Code != http.StatusNotFound || got.Body.Len() != 0 {
		t.Fatalf("unknown route response = %d %q", got.Code, got.Body.String())
	}
	if got := request(http.MethodGet, "csp", "application/csp-report"); got.Code != http.StatusMethodNotAllowed || got.Header().Get("Allow") != http.MethodPost || got.Body.Len() != 0 {
		t.Fatalf("method response = %d headers=%v body=%q", got.Code, got.Header(), got.Body.String())
	}
	if got := request(http.MethodPost, "csp", "text/plain"); got.Code != http.StatusUnsupportedMediaType || got.Body.Len() != 0 {
		t.Fatalf("media response = %d %q", got.Code, got.Body.String())
	}
	if got := request(http.MethodPost, "csp", "application/csp-report"); got.Code != http.StatusNoContent || got.Body.Len() != 0 {
		t.Fatalf("malformed supported report response = %d %q", got.Code, got.Body.String())
	}
	limited := request(http.MethodPost, "nel", "application/reports+json")
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") != "1" || limited.Body.Len() != 0 {
		t.Fatalf("rate limit response = %d headers=%v body=%q", limited.Code, limited.Header(), limited.Body.String())
	}
}

func TestPublicReportsTypeRouting(t *testing.T) {
	for route, accepted := range map[string]string{
		"csp": "csp-violation", "nel": "network-error", "deprecation": "deprecation",
		"intervention": "intervention", "crash": "crash", "default": "crash",
	} {
		if !reportTypeAllowed(route, accepted) {
			t.Errorf("route %q rejected its type %q", route, accepted)
		}
	}
	if reportTypeAllowed("default", "network-error") || reportTypeAllowed("nel", "csp-violation") {
		t.Fatal("report type crossed into another route's allow-list")
	}
}

func TestPublicReportsHonorCSPDisableAndSampling(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		sample  float64
		want    int
	}{
		{name: "disabled", enabled: false, sample: 1, want: 0},
		{name: "sampled out", enabled: true, sample: 0, want: 0},
		{name: "enabled", enabled: true, sample: 1, want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			logged := 0
			securityLog := false
			handler := PublicReports(PublicReportOptions{
				CSPReportsEnabled:   func() bool { return test.enabled },
				CSPReportSampleRate: func() float64 { return test.sample },
				Log: func(security bool, event, _, _, _, _ string, _ map[string]any) {
					logged++
					securityLog = security && event == "security.csp_violation"
				},
			})
			request := func(name string) {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+name, strings.NewReader(`[ {"type":"csp-violation","body":{"blockedURL":"https://evil.example/"}} ]`))
				req.SetPathValue("name", name)
				req.Header.Set("Content-Type", "application/reports+json")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
					t.Fatalf("report response = %d %q, want empty 204", rec.Code, rec.Body.String())
				}
			}
			request("default")
			if test.enabled && test.sample == 1 {
				if logged != test.want || !securityLog {
					t.Fatalf("default CSP report logs=%d security=%t, want one security event", logged, securityLog)
				}
				return
			}
			if logged != test.want {
				t.Fatalf("CSP report logs=%d, want %d", logged, test.want)
			}
		})
	}
}

func TestErrorReportSourceURLIsSanitized(t *testing.T) {
	reports := parsePublicReports("error", "application/json", []byte(`{"message":"broken","source":"https://app.example.test/app.js?token=secret#fragment","lineno":4,"colno":2,"stack":"at fn (/srv/redxt/app.js:3:4)","unknown":"drop"}`))
	if len(reports) != 1 {
		t.Fatalf("parsed error reports = %#v", reports)
	}
	if got, want := reports[0].fields["source"], "https://app.example.test/app.js"; got != want {
		t.Fatalf("sanitized source = %#v, want %q", got, want)
	}
	if got, want := reports[0].fields["stack"], "at fn (app.js:3:4)"; got != want {
		t.Fatalf("sanitized stack = %#v, want %q", got, want)
	}
	if _, ok := reports[0].fields["unknown"]; ok {
		t.Fatalf("unknown error report field survived: %#v", reports[0].fields)
	}
}
