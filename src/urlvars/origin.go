package urlvars

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// IsOwnOrigin reports whether origin belongs to a configured or locally
// identified server origin. Request Host is considered only behind a trusted
// proxy when it came from an accepted forwarded-host header.
func (r *Resolver) IsOwnOrigin(origin string, req *http.Request, overlayHosts ...string) bool {
	target, ok := canonicalOrigin(origin)
	if !ok || r == nil {
		return false
	}

	r.mu.RLock()
	publicOrigin := r.publicOrigin
	httpsServing := r.httpsServing
	httpPort := r.listenPort
	httpsPort := r.httpsPort
	learnedProxyScheme := r.learnedProxyScheme
	domains := append([]string(nil), r.domains...)
	hostname := r.hostname
	onion := r.onion
	i2p := r.i2p
	learnedSchemes := make(map[string]string, len(r.learnedOriginSchemes)+len(r.lastOriginWrite))
	for host, scheme := range r.learnedOriginSchemes {
		learnedSchemes[host] = scheme
	}
	for host, learned := range r.lastOriginWrite {
		learnedSchemes[host] = learned.scheme
	}
	r.mu.RUnlock()

	if configured, valid := canonicalOrigin(publicOrigin); valid && configured == target {
		return true
	}
	if originForHost(target, onion, "http", "") {
		return true
	}
	if originForHost(target, i2p, "http", "") {
		return true
	}
	for _, host := range domains {
		if originForListenerHost(target, host, httpPort, httpsPort, httpsServing) {
			return true
		}
	}
	for host, scheme := range learnedSchemes {
		if originForHost(target, host, scheme, "") {
			return true
		}
	}
	for _, host := range r.LearnedHosts() {
		scheme, knownScheme := learnedSchemes[host]
		if !knownScheme {
			scheme = learnedProxyScheme
		}
		if originForHost(target, host, scheme, "") {
			return true
		}
	}
	for _, host := range overlayHosts {
		if originForListenerHost(target, host, httpPort, httpsPort, httpsServing) {
			return true
		}
	}
	if req != nil && r.IsTrustedProxy(req.RemoteAddr) {
		if host, hostPort, ok := r.proxyHost(req); ok {
			scheme := r.resolveProto(req, true)
			if hostPort == "" {
				hostPort = validPort(firstValue(req.Header.Get(HeaderForwardedPort)))
			}
			if originForHost(target, host, scheme, hostPort) {
				return true
			}
		}
	}

	if len(domains) != 0 || strings.TrimSpace(publicOrigin) != "" {
		return false
	}
	selfHosts := []string{"localhost", "127.0.0.1", "::1", hostname}
	for _, ip := range interfaceIPs() {
		selfHosts = append(selfHosts, ip.String())
	}
	for _, host := range selfHosts {
		if originForListenerHost(target, host, httpPort, httpsPort, httpsServing) {
			return true
		}
	}
	return false
}

func originForListenerHost(target, host, httpPort, httpsPort string, httpsServing bool) bool {
	host = normalizeOriginHost(host)
	if host == "" {
		return false
	}
	plainPort := httpPort
	if httpsServing && httpsPort == httpPort {
		plainPort = ""
	}
	if plainPort != "" && originForHost(target, host, "http", plainPort) {
		return true
	}
	if httpsServing {
		if httpsPort == "" {
			httpsPort = httpPort
		}
		return originForHost(target, host, "https", httpsPort)
	}
	return false
}

func originForHost(target, host, scheme, port string) bool {
	if embeddedHost, embeddedPort := splitHostPort(host); embeddedPort != "" {
		host = embeddedHost
		if port == "" {
			port = embeddedPort
		}
	}
	host = normalizeOriginHost(host)
	if host == "" || scheme != "http" && scheme != "https" {
		return false
	}
	if port != "" && validPort(port) == "" {
		return false
	}
	return target == canonicalOriginValue(scheme, host, port)
}

func normalizeOriginHost(host string) string {
	host = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(host), "."))
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	canonical, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return ""
	}
	return strings.ToLower(canonical)
}

func canonicalOrigin(raw string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := normalizeOriginHost(parsed.Hostname())
	if host == "" {
		return "", false
	}
	port := parsed.Port()
	if port != "" && validPort(port) == "" {
		return "", false
	}
	return canonicalOriginValue(scheme, host, port), true
}

// IsValidOrigin reports whether raw is a valid absolute HTTP(S) origin.
func IsValidOrigin(raw string) bool {
	_, ok := canonicalOrigin(raw)
	return ok
}

func canonicalOriginValue(scheme, host, port string) string {
	port = validPort(port)
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "" {
		if strings.Contains(host, ":") {
			authority = net.JoinHostPort(host, port)
		} else {
			authority = authority + ":" + port
		}
	}
	return scheme + "://" + authority
}
