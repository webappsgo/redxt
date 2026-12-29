package middleware

import (
	"encoding/json"
	"io"
	"math"
	"math/rand"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

const maxPublicReportBytes = 1 << 20

var reportPathPattern = regexp.MustCompile(`(/[\w./-]+)`)

// PublicReportOptions configures the anonymous browser report sink.
type PublicReportOptions struct {
	CurrentConfig       func() config.WebReports
	CSPReportsEnabled   func() bool
	CSPReportSampleRate func() float64
	ClientIP            func(*http.Request) string
	Log                 func(security bool, event, ip, userAgent, route, reportType string, fields map[string]any)
	Now                 func() time.Time
}

type reportBucket struct {
	tokens float64
	last   time.Time
}

// PublicReports handles anonymous browser reports without reflecting or
// persisting their request bodies outside the configured log stream.
func PublicReports(opts PublicReportOptions) http.Handler {
	if opts.ClientIP == nil {
		opts.ClientIP = remoteHost
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.CurrentConfig == nil {
		opts.CurrentConfig = func() config.WebReports {
			return config.WebReports{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10}
		}
	}
	var mu sync.Mutex
	buckets := make(map[string]reportBucket)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !validReportName(name) {
			writeReportStatus(w, http.StatusNotFound, 0)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeReportStatus(w, http.StatusMethodNotAllowed, 0)
			return
		}

		config := opts.CurrentConfig()
		if config.RateLimitPerMinute <= 0 {
			config.RateLimitPerMinute = 60
		}
		if config.RateLimitPerIPBurst <= 0 {
			config.RateLimitPerIPBurst = 10
		}
		ip := opts.ClientIP(r)
		now := opts.Now()
		mu.Lock()
		bucket := buckets[ip]
		if bucket.last.IsZero() {
			bucket.tokens = float64(config.RateLimitPerIPBurst)
			bucket.last = now
		}
		elapsed := now.Sub(bucket.last).Seconds()
		if elapsed > 0 {
			bucket.tokens = math.Min(float64(config.RateLimitPerIPBurst), bucket.tokens+elapsed*float64(config.RateLimitPerMinute)/60)
			bucket.last = now
		}
		if bucket.tokens < 1 {
			wait := time.Duration(math.Ceil((1-bucket.tokens)*60/float64(config.RateLimitPerMinute))) * time.Second
			buckets[ip] = bucket
			mu.Unlock()
			if wait < time.Second {
				wait = time.Second
			}
			writeReportStatus(w, http.StatusTooManyRequests, int(math.Ceil(wait.Seconds())))
			return
		}
		bucket.tokens--
		buckets[ip] = bucket
		if len(buckets) > 10000 {
			for key, value := range buckets {
				if now.Sub(value.last) > 10*time.Minute {
					delete(buckets, key)
				}
			}
			for len(buckets) > 10000 {
				oldestKey := ""
				var oldest time.Time
				for key, value := range buckets {
					if oldestKey == "" || value.last.Before(oldest) {
						oldestKey, oldest = key, value.last
					}
				}
				delete(buckets, oldestKey)
			}
		}
		mu.Unlock()

		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !reportMediaTypeAllowed(name, mediaType) {
			writeReportStatus(w, http.StatusUnsupportedMediaType, 0)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPublicReportBytes))
		if err != nil {
			writeReportStatus(w, http.StatusNoContent, 0)
			return
		}
		for _, report := range parsePublicReports(name, mediaType, body) {
			if report.typeName == "csp-violation" && opts.CSPReportsEnabled != nil && !opts.CSPReportsEnabled() {
				continue
			}
			if report.typeName == "csp-violation" && opts.CSPReportSampleRate != nil {
				rate := opts.CSPReportSampleRate()
				if rate < 1 && rand.Float64() >= rate {
					continue
				}
			}
			security := report.typeName == "csp-violation" || report.route == "nel" || report.route == "error"
			event := "security.browser_report"
			if report.typeName == "csp-violation" {
				event = "security.csp_violation"
			}
			if opts.Log != nil {
				opts.Log(security, event, ip, r.UserAgent(), report.route, report.typeName, report.fields)
			}
		}
		writeReportStatus(w, http.StatusNoContent, 0)
	})
}

type acceptedReport struct {
	route    string
	typeName string
	fields   map[string]any
}

func validReportName(name string) bool {
	switch name {
	case "default", "nel", "csp", "deprecation", "intervention", "crash", "error":
		return true
	default:
		return false
	}
}

func reportMediaTypeAllowed(name, mediaType string) bool {
	switch name {
	case "csp":
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	case "error":
		return mediaType == "application/json"
	default:
		return mediaType == "application/reports+json"
	}
}

func parsePublicReports(name, mediaType string, data []byte) []acceptedReport {
	if mediaType == "application/json" && name == "error" {
		var body map[string]json.RawMessage
		if json.Unmarshal(data, &body) != nil {
			return nil
		}
		fields := allowedFields(body, []string{"message", "source", "lineno", "colno", "stack"})
		if len(fields) == 0 {
			return nil
		}
		return []acceptedReport{{route: name, typeName: "error", fields: sanitizeReportFields(fields)}}
	}
	if mediaType == "application/csp-report" {
		var legacy map[string]map[string]json.RawMessage
		if json.Unmarshal(data, &legacy) != nil {
			return nil
		}
		fields := allowedFields(legacy["csp-report"], []string{"document-uri", "referrer", "blocked-uri", "effective-directive", "original-policy", "source-file", "sample", "disposition", "status-code", "line-number", "column-number"})
		if len(fields) == 0 {
			return nil
		}
		return []acceptedReport{{route: name, typeName: "csp-violation", fields: sanitizeReportFields(fields)}}
	}
	var reports []map[string]json.RawMessage
	if json.Unmarshal(data, &reports) != nil {
		return nil
	}
	out := make([]acceptedReport, 0, len(reports))
	for _, item := range reports {
		var typeName string
		_ = json.Unmarshal(item["type"], &typeName)
		if !reportTypeAllowed(name, typeName) {
			continue
		}
		fields := allowedFields(item, []string{"type", "age", "url", "user_agent"})
		var rawBody map[string]json.RawMessage
		if json.Unmarshal(item["body"], &rawBody) == nil {
			fields["body"] = allowedFields(rawBody, reportBodyFields(typeName))
		}
		out = append(out, acceptedReport{route: name, typeName: typeName, fields: sanitizeReportFields(fields)})
	}
	return out
}

func reportTypeAllowed(route, reportType string) bool {
	switch route {
	case "csp":
		return reportType == "csp-violation"
	case "nel":
		return reportType == "network-error"
	case "deprecation", "intervention", "crash":
		return reportType == route
	case "default":
		return reportType == "csp-violation" || reportType == "deprecation" || reportType == "intervention" || reportType == "crash"
	default:
		return false
	}
}

func reportBodyFields(reportType string) []string {
	switch reportType {
	case "csp-violation":
		return []string{"documentURL", "referrer", "blockedURL", "effectiveDirective", "originalPolicy", "sourceFile", "sample", "disposition", "statusCode", "lineNumber", "columnNumber"}
	case "network-error":
		return []string{"sampling_fraction", "elapsed_time", "phase", "type", "server_ip", "protocol", "referrer", "method", "status_code"}
	case "deprecation":
		return []string{"id", "anticipatedRemoval", "message", "sourceFile", "lineNumber", "columnNumber"}
	case "intervention":
		return []string{"id", "message", "sourceFile", "lineNumber", "columnNumber"}
	case "crash":
		return []string{"reason"}
	default:
		return nil
	}
}

func allowedFields(input map[string]json.RawMessage, names []string) map[string]any {
	fields := make(map[string]any)
	for _, name := range names {
		raw, ok := input[name]
		if !ok {
			continue
		}
		var value any
		if json.Unmarshal(raw, &value) == nil {
			fields[name] = value
		}
	}
	return fields
}

func sanitizeReportFields(fields map[string]any) map[string]any {
	clean := make(map[string]any, len(fields))
	for name, value := range fields {
		if nested, ok := value.(map[string]any); ok {
			clean[name] = sanitizeReportFields(nested)
			continue
		}
		text, ok := value.(string)
		if !ok {
			clean[name] = value
			continue
		}
		lower := strings.ToLower(name)
		if strings.Contains(lower, "url") || strings.Contains(lower, "uri") || lower == "referrer" || lower == "source" {
			if parsed, err := url.Parse(text); err == nil {
				parsed.RawQuery = ""
				parsed.ForceQuery = false
				parsed.Fragment = ""
				text = parsed.String()
			}
		}
		if strings.Contains(lower, "stack") {
			text = reportPathPattern.ReplaceAllStringFunc(text, func(match string) string { return filepath.Base(match) })
		}
		limit := 200
		if strings.Contains(lower, "stack") {
			limit = 2048
		}
		if len(text) > limit {
			text = text[:limit]
		}
		clean[name] = strings.Map(func(r rune) rune {
			if r < 32 && r != '\t' || r == 127 {
				return -1
			}
			return r
		}, text)
	}
	return clean
}

func writeReportStatus(w http.ResponseWriter, status, retryAfter int) {
	w.Header().Set("Content-Length", "0")
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(status)
}
