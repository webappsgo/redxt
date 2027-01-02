package server

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

// AutodiscoveryAPI identifies the versioned API available on this server.
type AutodiscoveryAPI struct {
	CurrentVersion string `json:"current_version"`
}

// BinaryVersion is the release metadata clients use to validate an update.
type BinaryVersion struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// Autodiscovery is the machine-only /api/autodiscover response body.
// It deliberately contains only connection, version, and opt-in overlay
// information; it never publishes server settings or a config schema.
type Autodiscovery struct {
	API             AutodiscoveryAPI         `json:"api"`
	Name            string                   `json:"name"`
	Version         string                   `json:"version"`
	URLs            []string                 `json:"urls"`
	CLIVersions     map[string]BinaryVersion `json:"cli_versions"`
	AgentVersions   map[string]BinaryVersion `json:"agent_versions"`
	CLIMinVersion   string                   `json:"cli_min_version"`
	AgentMinVersion string                   `json:"agent_min_version"`
	Onion           string                   `json:"onion,omitempty"`
	I2P             string                   `json:"i2p,omitempty"`
}

// BuildAutodiscovery assembles the public origins and active, explicitly
// exposed overlay addresses for one request.
func BuildAutodiscovery(o Options, r *http.Request) Autodiscovery {
	base := RequestBaseURL(r, o.trustsProxy(r))
	urls := make([]string, 0, 1)
	appendOrigin := func(origin string) {
		origin = normalizeOrigin(origin, originScheme(base))
		if origin == "" || isOverlayOrigin(origin) {
			return
		}
		for _, existing := range urls {
			if strings.EqualFold(existing, origin) {
				return
			}
		}
		urls = append(urls, origin)
	}

	appendOrigin(base)
	for _, host := range strings.Split(config.Domain(), ",") {
		appendOrigin(host)
	}
	if o.LearnedHosts != nil {
		for _, host := range o.LearnedHosts() {
			appendOrigin(host)
		}
	}

	doc := Autodiscovery{
		API: AutodiscoveryAPI{
			CurrentVersion: strings.TrimPrefix(o.Config.APIBasePath(), "/api/"),
		},
		Name:            paths.ProjectName(),
		Version:         version.Version(),
		URLs:            urls,
		CLIVersions:     map[string]BinaryVersion{},
		AgentVersions:   map[string]BinaryVersion{},
		CLIMinVersion:   o.Config.Server.Update.CLIMinVersion,
		AgentMinVersion: o.Config.Server.Update.AgentMinVersion,
	}

	if o.OverlayAddresses != nil {
		onion, i2p := o.OverlayAddresses()
		if o.Config.Server.Tor.PublishAddress && onion != "" {
			doc.Onion = onion
		}
		if o.Config.Server.I2P.PublishAddress && i2p != "" {
			doc.I2P = i2p
		}
	}
	doc.CLIVersions = releaseAssets(cliBinaryDir(o), "cli")
	doc.AgentVersions = releaseAssets(agentBinaryDir(o), "agent")

	return doc
}

// NewAutodiscoverHandler answers GET /api/autodiscover.
func NewAutodiscoverHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc := BuildAutodiscovery(o, r)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		WriteNegotiated(w, r, o, httputil.NegotiateAPI, Payload{
			JSON: apierror.Response{OK: true, Data: doc},
			Text: autodiscoveryText(doc),
		})
	})
}

// autodiscoveryText renders only the fields exposed by the JSON contract.
func autodiscoveryText(doc Autodiscovery) string {
	var b strings.Builder
	b.WriteString("api.current_version: " + doc.API.CurrentVersion + "\n")
	b.WriteString("name: " + doc.Name + "\n")
	b.WriteString("version: " + doc.Version + "\n")
	for _, origin := range doc.URLs {
		b.WriteString("url: " + origin + "\n")
	}
	writeBinaryVersions(&b, "cli_versions", doc.CLIVersions)
	b.WriteString("cli_min_version: " + doc.CLIMinVersion + "\n")
	writeBinaryVersions(&b, "agent_versions", doc.AgentVersions)
	b.WriteString("agent_min_version: " + doc.AgentMinVersion + "\n")
	if doc.Onion != "" {
		b.WriteString("onion: " + doc.Onion + "\n")
	}
	if doc.I2P != "" {
		b.WriteString("i2p: " + doc.I2P + "\n")
	}
	return b.String()
}

func writeBinaryVersions(b *strings.Builder, key string, versions map[string]BinaryVersion) {
	platforms := make([]string, 0, len(versions))
	for platform := range versions {
		platforms = append(platforms, platform)
	}
	sort.Strings(platforms)
	for _, platform := range platforms {
		item := versions[platform]
		b.WriteString(key + "." + platform + ".version: " + item.Version + "\n")
		b.WriteString(key + "." + platform + ".sha256: " + item.SHA256 + "\n")
	}
}

// RequestBaseURL returns the scheme-and-host prefix a client used to
// reach this server. Forwarded headers are honored only for trusted peers.
func RequestBaseURL(r *http.Request, trusted bool) string {
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if trusted {
		if proto := headerFirst(r, "X-Forwarded-Proto"); proto == "http" || proto == "https" {
			scheme = proto
		}
		if forwarded := headerFirst(r, "X-Forwarded-Host"); forwarded != "" {
			host = forwarded
		}
	}
	return normalizeOrigin(host, scheme)
}

// normalizeOrigin returns a scheme and authority without a path. DOMAIN
// entries may be bare hosts or explicit origins; malformed values are
// ignored instead of being advertised to clients.
func normalizeOrigin(value, defaultScheme string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}

	var parsed *url.URL
	var err error
	if strings.Contains(value, "://") {
		parsed, err = url.Parse(value)
	} else {
		if defaultScheme != "http" && defaultScheme != "https" {
			return ""
		}
		parsed, err = url.Parse(defaultScheme + "://" + value)
	}
	if err != nil {
		return ""
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return ""
	}

	host := parsed.Host
	if parsed.Scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	} else {
		host = strings.TrimSuffix(host, ":443")
	}
	return parsed.Scheme + "://" + host
}

func originScheme(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "http"
	}
	return parsed.Scheme
}

func isOverlayOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".b32.i2p")
}

// headerFirst returns the first comma-separated value in a proxy chain.
func headerFirst(r *http.Request, name string) string {
	value := r.Header.Get(name)
	if value == "" {
		return ""
	}
	if i := strings.IndexByte(value, ','); i >= 0 {
		value = value[:i]
	}
	return strings.TrimSpace(value)
}
