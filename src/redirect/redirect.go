// Package redirect serves DNS-record-backed HTTP redirect rules.
package redirect

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
)

// RecordSource returns active, verified redirect records for one organization
// and request host. It must never return records owned by another org.
type RecordSource interface {
	RedirectRecords(context.Context, int64, string) ([]model.Record, error)
}

// Options contains deployment policy for public redirects.
type Options struct {
	ServiceDomains []string
	DefaultURL     string
	BlockedHost    func(context.Context, int64, string) bool
	BlockedPath    func(context.Context, int64, string) bool
}

// Handler serves a custom domain whose purpose is redirect.
type Handler struct {
	source  RecordSource
	options Options
}

// NewHandler creates a redirect handler backed by the organization DNS store.
func NewHandler(source RecordSource, options Options) *Handler {
	options.ServiceDomains = append([]string(nil), options.ServiceDomains...)
	for i := range options.ServiceDomains {
		options.ServiceDomains[i] = canonicalHost(options.ServiceDomains[i])
	}
	return &Handler{source: source, options: options}
}

// ServeHTTP resolves CNAME targets before TXT rules, preserving redirect.center
// precedence when a name has both forms.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	domain, ok := customDomainFromRequest(r)
	if !ok || h.source == nil {
		http.NotFound(w, r)
		return
	}
	host := canonicalHost(r.Host)
	if host == "" || h.isBlocked(r.Context(), domain.OrgID, host, r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	records, err := h.source.RedirectRecords(r.Context(), domain.OrgID, host)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if target, found, parseErr := h.cnameTarget(records, host, r); found {
		if parseErr != nil {
			h.fallback(w, r)
			return
		}
		h.respondRedirect(w, r, target.url, target.status, target.headers)
		return
	}
	target, found, parseErr := h.txtTarget(records, host, r)
	if !found {
		h.fallback(w, r)
		return
	}
	if parseErr != nil {
		h.fallback(w, r)
		return
	}
	if target.kind == "gometa" {
		h.respondGoMeta(w, r, target)
		return
	}
	h.respondRedirect(w, r, target.url, target.status, target.headers)
}

type target struct {
	url     *url.URL
	status  int
	headers http.Header
	kind    string
	to      string
	vcs     string
}

func (h *Handler) cnameTarget(records []model.Record, host string, r *http.Request) (target, bool, error) {
	domain, _ := customDomainFromRequest(r)
	for pass := 0; pass < 2; pass++ {
		for _, record := range records {
			if !strings.EqualFold(record.Type, "CNAME") || record.Disabled || !record.Healthy || !ownerMatches(record, host) {
				continue
			}
			exact := canonicalHost(record.Name) == canonicalHost(host)
			if exact != (pass == 0) {
				continue
			}
			to, status, headers, err := parseCNAME(record.RData, r, h.options.ServiceDomains)
			if err != nil {
				return target{}, true, err
			}
			if h.blockedTarget(r, domain.OrgID, host, to) {
				return target{}, true, errors.New("redirect target is blocked")
			}
			return target{url: to, status: status, headers: headers}, true, nil
		}
	}
	return target{}, false, nil
}

func (h *Handler) txtTarget(records []model.Record, host string, r *http.Request) (target, bool, error) {
	domain, _ := customDomainFromRequest(r)
	name := "_redirect." + host
	var exact []model.Record
	for _, record := range records {
		if strings.EqualFold(record.Type, "TXT") && !record.Disabled && record.Healthy && ownerMatches(record, name) {
			exact = append(exact, record)
		}
	}
	if len(exact) == 0 {
		return target{}, false, nil
	}
	record := exact[0]
	fields, err := parseTXT(record.RData)
	if err != nil {
		return target{}, true, err
	}
	if fields["v"] != "txtv0" {
		return target{}, true, errors.New("unsupported TXT redirect version")
	}
	kind := fields["type"]
	if kind != "host" && kind != "path" && kind != "gometa" && kind != "dockerv2" {
		return target{}, true, errors.New("unsupported TXT redirect type")
	}
	if kind == "path" {
		return h.pathTarget(records, host, r, fields)
	}
	to := fields["to"]
	if kind == "dockerv2" && !isDockerRequest(r.URL.Path) {
		to = fields["website"]
	}
	if kind == "gometa" {
		to = fields["to"]
	}
	if to == "" {
		return target{}, true, errors.New("redirect destination is missing")
	}
	pathMode := fields["path"]
	if kind == "dockerv2" && isDockerRequest(r.URL.Path) {
		pathMode = "append"
	}
	parsed, err := buildTXTURL(to, r.URL, pathMode)
	if err != nil {
		return target{}, true, err
	}
	if h.blockedTarget(r, domain.OrgID, host, parsed) {
		return target{}, true, errors.New("redirect target is blocked")
	}
	status, err := txtStatus(fields["code"])
	if err != nil {
		return target{}, true, err
	}
	headers, err := customHeaders(fields)
	if err != nil {
		return target{}, true, err
	}
	return target{url: parsed, status: status, headers: headers, kind: kind, to: to, vcs: fields["vcs"]}, true, nil
}

func (h *Handler) pathTarget(records []model.Record, host string, r *http.Request, fields map[string]string) (target, bool, error) {
	return h.pathTargetDepth(records, host, r, fields, 0)
}

func (h *Handler) pathTargetDepth(records []model.Record, host string, r *http.Request, fields map[string]string, depth int) (target, bool, error) {
	if depth >= 8 {
		return target{}, true, errors.New("path redirect chain exceeds its limit")
	}
	matchPath := r.URL.Path
	if strings.Contains(fields["re"], "?query") && r.URL.RawQuery != "" {
		matchPath += "?" + r.URL.RawQuery
	}
	segments, err := pathSegmentsForRule(matchPath, fields["re"])
	if err != nil {
		return target{}, true, err
	}
	if len(segments) == 0 {
		if fields["re"] != "" {
			return h.targetFromFields(host, r, fields, fields["to"])
		}
		return h.targetFromFields(host, r, fields, fields["root"])
	}
	labels := make([]string, len(segments))
	for i, segment := range segments {
		labels[i] = strings.ReplaceAll(segment, ".", "-")
	}
	fromApplied := false
	if from := fields["from"]; from != "" && !strings.Contains(fields["re"], "(?P<") {
		labels, err = reorderPath(labels, from)
		if err != nil {
			return target{}, true, err
		}
		fromApplied = true
	}
	for count := len(labels); count > 0; count-- {
		candidate := append([]string(nil), labels[:count]...)
		if !fromApplied {
			candidate = reverse(candidate)
		}
		candidates := [][]string{candidate}
		for i := range candidate {
			wildcard := append([]string(nil), candidate...)
			wildcard[i] = "_"
			candidates = append(candidates, wildcard)
		}
		for _, parts := range candidates {
			name := "_redirect." + strings.Join(parts, ".") + "." + host
			if found := findTXT(records, name); len(found) > 0 {
				directive, err := parseTXT(found[0].RData)
				if err != nil {
					return target{}, true, err
				}
				if directive["v"] != "txtv0" {
					return target{}, true, errors.New("unsupported TXT redirect version")
				}
				if directive["type"] != "host" && directive["type"] != "path" && directive["type"] != "gometa" && directive["type"] != "dockerv2" {
					return target{}, true, errors.New("unsupported TXT redirect type")
				}
				if directive["type"] == "path" {
					return h.pathTargetDepth(records, host, r, mergeFields(fields, directive), depth+1)
				}
				return h.targetFromFields(host, r, mergeFields(fields, directive), directive["to"])
			}
		}
	}
	if wildcard := findTXT(records, "_redirect._."+host); len(wildcard) > 0 {
		directive, err := parseTXT(wildcard[0].RData)
		if err != nil {
			return target{}, true, err
		}
		if directive["v"] != "txtv0" {
			return target{}, true, errors.New("unsupported TXT redirect version")
		}
		if directive["type"] != "host" && directive["type"] != "path" && directive["type"] != "gometa" && directive["type"] != "dockerv2" {
			return target{}, true, errors.New("unsupported TXT redirect type")
		}
		if directive["type"] == "path" {
			return h.pathTargetDepth(records, host, r, mergeFields(fields, directive), depth+1)
		}
		return h.targetFromFields(host, r, mergeFields(fields, directive), directive["to"])
	}
	return h.targetFromFields(host, r, fields, fields["to"])
}

func (h *Handler) targetFromFields(host string, r *http.Request, fields map[string]string, to string) (target, bool, error) {
	if to == "" {
		return target{}, true, errors.New("redirect destination is missing")
	}
	pathMode := fields["path"]
	if fields["type"] == "dockerv2" && isDockerRequest(r.URL.Path) {
		pathMode = "append"
	}
	parsed, err := buildTXTURL(to, r.URL, pathMode)
	if err != nil {
		return target{}, true, err
	}
	domain, _ := customDomainFromRequest(r)
	if isLoop(host, parsed.Hostname()) || h.isBlocked(r.Context(), domain.OrgID, parsed.Hostname(), parsed.Path) {
		return target{}, true, errors.New("redirect target is blocked")
	}
	status, err := txtStatus(fields["code"])
	if err != nil {
		return target{}, true, err
	}
	headers, err := customHeaders(fields)
	if err != nil {
		return target{}, true, err
	}
	return target{url: parsed, status: status, headers: headers, kind: fields["type"], to: to, vcs: fields["vcs"]}, true, nil
}

func parseCNAME(raw string, request *http.Request, services []string) (*url.URL, int, http.Header, error) {
	targetHost := canonicalHost(raw)
	if targetHost == "" {
		return nil, 0, nil, errors.New("empty CNAME target")
	}
	serviceMatched := false
	for _, service := range services {
		if targetHost == service {
			return nil, 0, nil, errors.New("CNAME target does not identify a destination")
		}
		if strings.HasSuffix(targetHost, "."+service) {
			targetHost = strings.TrimSuffix(targetHost, "."+service)
			serviceMatched = true
			break
		}
	}
	if !serviceMatched {
		return nil, 0, nil, errors.New("CNAME target is outside the redirect service domain")
	}
	parts := strings.Split(targetHost, ".")
	kept := make([]string, 0, len(parts))
	paths := []string{}
	queries := []string{}
	protocol, status, port := "http", http.StatusMovedPermanently, ""
	uri := false
	for i := 0; i < len(parts); i++ {
		label := parts[i]
		switch {
		case label == "opts-https" || label == "_https":
			protocol = "https"
		case label == "opts-uri" || label == "_uri":
			uri = true
		case strings.HasPrefix(label, "opts-statuscode-") || strings.HasPrefix(label, "_statuscode-"):
			value := strings.TrimPrefix(strings.TrimPrefix(label, "opts-"), "_statuscode-")
			value = strings.TrimPrefix(value, "statuscode-")
			parsed, err := strconv.Atoi(value)
			if err != nil || !validRedirectStatus(parsed) {
				return nil, 0, nil, errors.New("invalid CNAME status")
			}
			status = parsed
		case strings.HasPrefix(label, "opts-port-") || strings.HasPrefix(label, "_port-"):
			port = strings.TrimPrefix(strings.TrimPrefix(label, "opts-"), "_port-")
			port = strings.TrimPrefix(port, "port-")
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return nil, 0, nil, errors.New("invalid CNAME port")
			}
		case strings.HasPrefix(label, "opts-path-") || strings.HasPrefix(label, "_path-"):
			encoded := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(label, "opts-"), "path-"), "_path-")
			encoded = strings.ReplaceAll(strings.ReplaceAll(encoded, "-", "="), "_", "=")
			decoded, err := decodeBase32Label(encoded)
			if err != nil || !validPath(string(decoded)) {
				return nil, 0, nil, errors.New("invalid CNAME path")
			}
			paths = append(paths, string(decoded))
		case label == "opts-query" || label == "_query" || label == "query":
			if i+1 >= len(parts) {
				return nil, 0, nil, errors.New("missing CNAME query")
			}
			i++
			decoded, err := decodeBase32Label(parts[i])
			if err != nil {
				return nil, 0, nil, err
			}
			queries = append(queries, string(decoded))
		case label == "opts-slash" || label == "_slash" || label == "slash":
			pathParts := make([]string, 0)
			for i+1 < len(parts) && !isCNAMEOption(parts[i+1]) {
				i++
				pathParts = append(pathParts, strings.ReplaceAll(parts[i], "_", "/"))
			}
			if len(pathParts) == 0 {
				paths = append(paths, "/")
			} else {
				paths = append(paths, "/"+strings.Join(pathParts, "/"))
			}
		default:
			kept = append(kept, label)
		}
	}
	host := strings.Join(kept, ".")
	if host == "" || strings.ContainsAny(host, " /\\:@") {
		return nil, 0, nil, errors.New("invalid CNAME destination host")
	}
	if port != "" {
		host = host + ":" + port
	}
	u := &url.URL{Scheme: protocol, Host: host}
	if uri {
		u.Path = request.URL.Path
		u.RawQuery = request.URL.RawQuery
	}
	for _, path := range paths {
		u.Path = joinURLPath(path, u.Path)
	}
	if len(queries) > 0 {
		query, err := url.ParseQuery(strings.Join(queries, "&"))
		if err != nil {
			return nil, 0, nil, errors.New("invalid CNAME query")
		}
		queryValues := u.Query()
		for key, values := range query {
			for _, value := range values {
				queryValues.Add(key, value)
			}
		}
		u.RawQuery = queryValues.Encode()
	}
	return u, status, nil, nil
}

func parseTXT(raw string) (map[string]string, error) {
	text, err := joinTXTStrings(raw)
	if err != nil {
		return nil, err
	}
	fields := map[string]string{}
	for _, part := range strings.Split(text, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if !validFieldName(key) {
			return nil, errors.New("invalid TXT directive key")
		}
		if _, exists := fields[key]; exists {
			return nil, errors.New("duplicate TXT directive")
		}
		decoded, err := url.QueryUnescape(strings.TrimSpace(value))
		if err != nil {
			return nil, errors.New("invalid TXT directive encoding")
		}
		fields[key] = decoded
	}
	return fields, nil
}

func buildTXTURL(destination string, request *url.URL, pathMode string) (*url.URL, error) {
	u, err := url.Parse(destination)
	if err != nil || u.User != nil || u.Opaque != "" || strings.ContainsAny(destination, "\\\r\n\x00") {
		return nil, errors.New("redirect destination is invalid")
	}
	if u.IsAbs() {
		if u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("redirect destination must use HTTP or HTTPS")
		}
	} else if u.Host != "" || u.Scheme != "" || strings.HasPrefix(destination, "//") || strings.HasPrefix(destination, "/\\") {
		return nil, errors.New("relative redirect destination must stay on the current host")
	}
	if pathMode == "append" || (pathMode == "" && destinationHasTrailingSlash(destination)) {
		u.Path = joinURLPath(u.Path, request.Path)
	} else if pathMode == "replace" {
		u.Path = request.Path
	} else if pathMode != "" && pathMode != "omit" {
		return nil, errors.New("unsupported redirect path behavior")
	}
	if request.RawQuery != "" && (pathMode == "append" || pathMode == "replace") {
		if u.RawQuery == "" {
			u.RawQuery = request.RawQuery
		}
	}
	return u, nil
}

func (h *Handler) respondRedirect(w http.ResponseWriter, r *http.Request, target *url.URL, status int, headers http.Header) {
	if target == nil || !validRedirectStatus(status) {
		h.fallback(w, r)
		return
	}
	for key, values := range headers {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	if status == http.StatusMovedPermanently && w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "public, max-age=604800")
	}
	http.Redirect(w, r, target.String(), status)
}

func (h *Handler) respondGoMeta(w http.ResponseWriter, r *http.Request, result target) {
	if result.to == "" {
		h.fallback(w, r)
		return
	}
	repository, err := url.Parse(result.to)
	if err != nil || repository.User != nil || repository.Hostname() == "" || (repository.Scheme != "https" && repository.Scheme != "http") || strings.ContainsAny(result.to, "\r\n\"<>") {
		h.fallback(w, r)
		return
	}
	vcs := "git"
	if result.vcs != "" {
		vcs = result.vcs
	}
	if vcs != "git" && vcs != "bzr" && vcs != "fossil" && vcs != "hg" && vcs != "svn" {
		h.fallback(w, r)
		return
	}
	for key, values := range result.headers {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	importPrefix := canonicalHost(r.Host) + strings.TrimSuffix(r.URL.Path, "/")
	_, _ = fmt.Fprintf(w, "<!doctype html><html><head><meta name=\"go-import\" content=\"%s\"></head></html>", template.HTMLEscapeString(strings.Join([]string{importPrefix, vcs, result.to}, " ")))
}

func (h *Handler) fallback(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(h.options.DefaultURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || canonicalHost(u.Host) == canonicalHost(r.Host) {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (h *Handler) blockedTarget(r *http.Request, orgID int64, sourceHost string, destination *url.URL) bool {
	resolved := destination
	if !destination.IsAbs() {
		resolved = r.URL.ResolveReference(destination)
	}
	if isLoop(sourceHost, resolved.Hostname()) {
		return true
	}
	return h.isBlocked(r.Context(), orgID, resolved.Hostname(), resolved.Path)
}

func (h *Handler) isBlocked(ctx context.Context, orgID int64, host, path string) bool {
	if host == "" || h.options.BlockedHost != nil && h.options.BlockedHost(ctx, orgID, canonicalHost(host)) {
		return true
	}
	return h.options.BlockedPath != nil && h.options.BlockedPath(ctx, orgID, path)
}

func customHeaders(fields map[string]string) (http.Header, error) {
	result := make(http.Header)
	for key, value := range fields {
		if key == "v" || key == "type" || key == "to" || key == "code" || key == "path" || key == "root" || key == "from" || key == "re" || key == "website" || key == "vcs" {
			continue
		}
		if !validHeaderName(key) || strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("invalid redirect header")
		}
		if strings.EqualFold(key, "Location") || strings.EqualFold(key, "Content-Length") || strings.EqualFold(key, "Transfer-Encoding") || strings.EqualFold(key, "Connection") || strings.EqualFold(key, "Set-Cookie") || strings.EqualFold(key, "Host") {
			return nil, errors.New("forbidden redirect header")
		}
		result.Add(key, value)
	}
	return result, nil
}

func txtStatus(raw string) (int, error) {
	if raw == "" {
		return http.StatusFound, nil
	}
	status, err := strconv.Atoi(raw)
	if err != nil || (status != http.StatusMovedPermanently && status != http.StatusFound) {
		return 0, errors.New("unsupported TXT redirect status")
	}
	return status, nil
}

func validRedirectStatus(status int) bool {
	return status == http.StatusMovedPermanently || status == http.StatusFound || status == http.StatusTemporaryRedirect || status == http.StatusPermanentRedirect
}

func ownerMatches(record model.Record, fqdn string) bool {
	owner := canonicalHost(record.Name)
	fqdn = canonicalHost(fqdn)
	if owner == "@" {
		return false
	}
	if owner == fqdn {
		return true
	}
	if strings.HasPrefix(owner, "*.") && strings.HasSuffix(fqdn, owner[1:]) {
		return strings.Count(fqdn, ".") == strings.Count(owner, ".")
	}
	return false
}

func findTXT(records []model.Record, name string) []model.Record {
	var result []model.Record
	for _, record := range records {
		if strings.EqualFold(record.Type, "TXT") && !record.Disabled && record.Healthy && ownerMatches(record, name) {
			result = append(result, record)
		}
	}
	return result
}

func joinTXTStrings(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty TXT data")
	}
	if !strings.Contains(raw, "\"") {
		return raw, nil
	}
	var values []string
	for len(raw) > 0 {
		raw = strings.TrimLeft(raw, " \t")
		if raw == "" {
			break
		}
		if raw[0] != '"' {
			return "", errors.New("invalid TXT presentation data")
		}
		end := 1
		for end < len(raw) {
			if raw[end] == '"' && raw[end-1] != '\\' {
				break
			}
			end++
		}
		if end >= len(raw) {
			return "", errors.New("unterminated TXT string")
		}
		value, err := strconv.Unquote(raw[:end+1])
		if err != nil {
			return "", err
		}
		values = append(values, value)
		raw = raw[end+1:]
	}
	return strings.Join(values, ""), nil
}

func pathSegments(path string) []string {
	matches := regexp.MustCompile(`/([A-Za-z0-9-._~!$'()*+,;=:@]+)`).FindAllStringSubmatch(path, -1)
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) > 1 && match[1] != "" {
			result = append(result, match[1])
		}
	}
	return result
}

func pathSegmentsForRule(path, expression string) ([]string, error) {
	if len(expression) > 256 || len(path) > 4096 {
		return nil, errors.New("path redirect input exceeds its limit")
	}
	if expression == "" {
		return sanitizePathLabels(pathSegments(path)), nil
	}
	compiled, err := regexp.Compile(expression)
	if err != nil {
		return nil, errors.New("invalid path matching expression")
	}
	matches := compiled.FindAllStringSubmatch(path, -1)
	if len(matches) > 32 {
		return nil, errors.New("path redirect contains too many segments")
	}
	names := compiled.SubexpNames()[1:]
	named := false
	for _, name := range names {
		named = named || name != ""
	}
	if named {
		if len(names) > 32 || len(names) != compiled.NumSubexp() {
			return nil, errors.New("named path expressions must name every capture")
		}
		order := append([]string(nil), names...)
		sort.Strings(order)
		var result []string
		if len(matches) > 0 {
			match := matches[0]
			for _, name := range order {
				index := compiled.SubexpIndex(name)
				if index > 0 && index < len(match) && match[index] != "" {
					result = append(result, match[index])
				}
			}
		}
		return sanitizePathLabels(result), nil
	}
	var result []string
	for _, match := range matches {
		if len(match) > 1 && match[1] != "" {
			result = append(result, match[1])
		}
	}
	return sanitizePathLabels(result), nil
}

func mergeFields(base, overlay map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(overlay))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range overlay {
		merged[key] = value
	}
	return merged
}

func sanitizePathLabels(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.ReplaceAll(value, ".", "-"))
		if len(value) > 63 || strings.ContainsAny(value, "/\\\x00") {
			continue
		}
		result = append(result, value)
	}
	return result
}

func reorderPath(labels []string, expression string) ([]string, error) {
	if !regexp.MustCompile(`^(?:/\$[0-9]+)+$`).MatchString(expression) {
		return nil, errors.New("invalid path ordering directive")
	}
	indices := regexp.MustCompile(`/\$(\d+)`).FindAllStringSubmatch(expression, -1)
	if len(indices) != len(labels) || len(indices) == 0 {
		return nil, errors.New("path ordering does not match the captured segments")
	}
	ordered := make(map[int]string, len(labels))
	for position, item := range indices {
		index, err := strconv.Atoi(item[1])
		if err != nil || index < 1 || index > len(labels) {
			return nil, errors.New("path ordering references an invalid capture")
		}
		if _, exists := ordered[index]; exists {
			return nil, errors.New("path ordering repeats a capture")
		}
		ordered[index] = labels[position]
	}
	result := make([]string, 0, len(labels))
	for index := len(labels); index > 0; index-- {
		result = append(result, ordered[index])
	}
	return result, nil
}

func reverse(parts []string) []string {
	copyOf := append([]string(nil), parts...)
	for left, right := 0, len(copyOf)-1; left < right; left, right = left+1, right-1 {
		copyOf[left], copyOf[right] = copyOf[right], copyOf[left]
	}
	return copyOf
}

func joinURLPath(base, suffix string) string {
	base = strings.TrimSuffix(base, "/")
	suffix = "/" + strings.TrimPrefix(suffix, "/")
	if base == "" {
		return suffix
	}
	return base + suffix
}

func validPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "\r\n\x00") && !strings.Contains(path, "..")
}

func canonicalHost(raw string) string {
	if host, _, found := strings.Cut(strings.TrimSpace(raw), ":"); found && !strings.Contains(raw, "]") {
		raw = host
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), ".")), ".")
}

func isLoop(source, destination string) bool {
	return canonicalHost(source) != "" && canonicalHost(source) == canonicalHost(destination)
}

func customDomainFromRequest(r *http.Request) (model.Domain, bool) {
	return middleware.CustomDomainFromContext(r.Context())
}

func validFieldName(value string) bool {
	return regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`).MatchString(value)
}

func validHeaderName(value string) bool {
	return regexp.MustCompile(`^[!#$%&'*+.^_` + "`" + `|~0-9A-Za-z-]+$`).MatchString(value)
}

func destinationHasTrailingSlash(value string) bool {
	return strings.HasSuffix(value, "/")
}

func isDockerRequest(path string) bool {
	return strings.HasPrefix(path, "/v2/") || path == "/v2"
}

func decodeBase32Label(value string) ([]byte, error) {
	value = strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(value, "-", "="), "_", "="))
	encoding := base32.StdEncoding
	if !strings.Contains(value, "=") {
		encoding = base32.StdEncoding.WithPadding(base32.NoPadding)
	}
	decoded, err := encoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid encoded redirect component: %w", err)
	}
	return decoded, nil
}

func isCNAMEOption(label string) bool {
	return label == "opts-https" || label == "_https" || label == "opts-uri" || label == "_uri" ||
		strings.HasPrefix(label, "opts-statuscode-") || strings.HasPrefix(label, "_statuscode-") ||
		strings.HasPrefix(label, "opts-port-") || strings.HasPrefix(label, "_port-") ||
		strings.HasPrefix(label, "opts-path-") || strings.HasPrefix(label, "_path-") ||
		label == "opts-query" || label == "_query" || label == "query" ||
		label == "opts-slash" || label == "_slash" || label == "slash"
}
