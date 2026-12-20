package urlvars

import (
	"net"
	"sort"
	"strings"
	"time"
)

// observation is a single host seen in a trusted reverse-proxy header.
type observation struct {
	host string
	at   time.Time
}

// observe records the resolved FQDN for the domain-learning algorithm
// and reports the FQDN the caller should use. When live reload is
// disabled the first resolved value is pinned and returned forever.
//
// Only hosts learned from a trusted reverse-proxy header feed the
// wildcard inference; an explicit multi-entry DOMAIN list disables
// learning entirely, per AI.md PART 8 ("Skip learning: If DOMAIN set").
func (r *Resolver) observe(fqdn string, fromProxy bool) string {
	r.mu.Lock()

	if !r.liveReload && r.pinned != "" {
		pinned := r.pinned
		r.mu.Unlock()
		return pinned
	}
	if r.pinned == "" {
		r.pinned = fqdn
	}

	if r.learning && fromProxy && len(r.domains) < 2 {
		now := r.now()
		r.pruneLocked(now)
		r.samples = append(r.samples, observation{host: fqdn, at: now})
	}

	previous := r.lastFQDN
	changed := previous != fqdn
	if changed {
		r.lastFQDN = fqdn
	}
	logChanges, logf, onChange := r.logChanges, r.logf, r.onChange

	r.mu.Unlock()

	if changed {
		if logChanges && logf != nil {
			logf("url detection: fqdn changed from %q to %q", previous, fqdn)
		}
		if onChange != nil {
			onChange(previous, fqdn)
		}
	}
	return fqdn
}

// pruneLocked drops observations that fell out of the sample window.
// The caller must hold the write lock.
func (r *Resolver) pruneLocked(now time.Time) {
	cutoff := now.Add(-r.sampleWindow)
	kept := r.samples[:0]
	for _, s := range r.samples {
		if s.at.After(cutoff) {
			kept = append(kept, s)
		}
	}
	r.samples = kept
}

// BaseDomain returns the inferred base domain: "myapp.com" even when the
// request arrived as "www.myapp.com". The first configured DOMAIN entry
// wins; otherwise the value is learned from observed hosts.
func (r *Resolver) BaseDomain() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if len(r.domains) > 0 {
		if base := BaseDomainOf(r.domains[0]); base != "" {
			return base
		}
		return r.domains[0]
	}
	if base, _ := r.dominantBaseLocked(); base != "" {
		return base
	}
	return BaseDomainOf(r.lastFQDN)
}

// WildcardDomain returns the inferred wildcard ("*.myapp.com") or "" when
// no wildcard pattern has been established. A multi-entry DOMAIN list
// establishes one directly as soon as two of its entries share a base
// domain; otherwise the pattern is learned, and needs min_samples
// distinct hosts within the sample window.
func (r *Resolver) WildcardDomain() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if len(r.domains) >= 2 {
		if base, distinct := dominantBase(r.domains); base != "" && distinct >= 2 {
			return "*." + base
		}
		return ""
	}

	base, distinct := r.dominantBaseLocked()
	if base == "" || distinct < r.minSamples {
		return ""
	}
	return "*." + base
}

// LearnedHosts returns restored and recently observed trusted-proxy hosts in
// stable lexical order.
func (r *Resolver) LearnedHosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.pruneLocked(r.now())
	seen := make(map[string]struct{}, len(r.learnedHosts)+len(r.samples))
	hosts := make([]string, 0, len(r.learnedHosts)+len(r.samples))
	for host := range r.learnedHosts {
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	for _, sample := range r.samples {
		host := strings.TrimSpace(sample.host)
		if host == "" {
			continue
		}
		key := strings.ToLower(host)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts
}

// LearnedOrigins returns the trusted-proxy hosts with their observed
// schemes in stable host order. Persisted hosts without a stored scheme
// use HTTPS as the public-origin default.
func (r *Resolver) LearnedOrigins() []LearnedOrigin {
	hosts := r.LearnedHosts()
	r.mu.RLock()
	schemes := make(map[string]string, len(r.learnedOriginSchemes))
	for host, scheme := range r.learnedOriginSchemes {
		schemes[host] = scheme
	}
	r.mu.RUnlock()

	origins := make([]LearnedOrigin, 0, len(hosts))
	for _, host := range hosts {
		scheme := schemes[host]
		if scheme == "" {
			scheme = ProtoHTTPS
		}
		origins = append(origins, LearnedOrigin{Host: host, Scheme: scheme})
	}
	return origins
}

// SetLearnedHosts replaces the persistent host snapshot loaded from the DB.
func (r *Resolver) SetLearnedHosts(hosts []string) {
	normalized := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if value := r.normalizeLearnedHost(host); value != "" {
			normalized[value] = struct{}{}
		}
	}
	r.mu.Lock()
	r.learnedHosts = normalized
	r.learnedOriginSchemes = make(map[string]string)
	r.mu.Unlock()
}

// LearnedOrigin contains a host restored from trusted-proxy persistence and
// the scheme observed with that host.
type LearnedOrigin struct {
	Host   string
	Scheme string
}

// SetLearnedOrigins replaces the persisted trusted-proxy origin snapshot.
func (r *Resolver) SetLearnedOrigins(origins []LearnedOrigin) {
	hosts := make(map[string]struct{}, len(origins))
	schemes := make(map[string]string, len(origins))
	for _, origin := range origins {
		host := r.normalizeLearnedHost(origin.Host)
		scheme := normalizeScheme(origin.Scheme)
		if host == "" || scheme == "" {
			continue
		}
		hosts[host] = struct{}{}
		schemes[host] = scheme
	}
	r.mu.Lock()
	r.learnedHosts = hosts
	r.learnedOriginSchemes = schemes
	r.mu.Unlock()
}

func (r *Resolver) normalizeLearnedHost(raw string) string {
	host, port := splitHostPort(raw)
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !isLearnableDNSHost(host) {
		return ""
	}
	if port == "" {
		return host
	}
	port = validPort(port)
	if port == "" {
		return ""
	}
	return host + ":" + port
}

func isLearnableDNSHost(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			isLetter := char >= 'a' && char <= 'z'
			isDigit := char >= '0' && char <= '9'
			if !isLetter && !isDigit && char != '-' {
				return false
			}
		}
	}
	return true
}

func (r *Resolver) rememberTrustedOrigin(host, scheme string) {
	host = r.normalizeLearnedHost(host)
	scheme = normalizeScheme(scheme)
	if host == "" || scheme == "" {
		return
	}
	now := r.now()
	r.mu.Lock()
	r.learnedHosts[host] = struct{}{}
	previous, exists := r.lastOriginWrite[host]
	if exists && now.Sub(previous.at) < time.Minute && previous.scheme == scheme {
		r.mu.Unlock()
		return
	}
	r.lastOriginWrite[host] = originWrite{at: now, scheme: scheme}
	callback := r.onTrustedOrigin
	r.mu.Unlock()
	if callback != nil {
		callback(host, scheme)
	}
}

// dominantBaseLocked returns the most-observed base domain within the
// sample window and how many distinct hosts contributed to it. The
// caller must hold at least the read lock.
func (r *Resolver) dominantBaseLocked() (string, int) {
	cutoff := r.now().Add(-r.sampleWindow)
	hosts := make([]string, 0, len(r.samples))
	for _, s := range r.samples {
		if s.at.After(cutoff) {
			hosts = append(hosts, s.host)
		}
	}
	return dominantBase(hosts)
}

// dominantBase groups hosts by their base domain and returns the base
// with the most distinct hosts, ties broken by total observations and
// then alphabetically so the result is deterministic.
func dominantBase(hosts []string) (string, int) {
	distinct := map[string]map[string]bool{}
	total := map[string]int{}

	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		base := BaseDomainOf(host)
		if base == "" {
			continue
		}
		if distinct[base] == nil {
			distinct[base] = map[string]bool{}
		}
		distinct[base][host] = true
		total[base]++
	}
	if len(distinct) == 0 {
		return "", 0
	}

	bases := make([]string, 0, len(distinct))
	for base := range distinct {
		bases = append(bases, base)
	}
	sort.Slice(bases, func(i, j int) bool {
		a, b := bases[i], bases[j]
		if len(distinct[a]) != len(distinct[b]) {
			return len(distinct[a]) > len(distinct[b])
		}
		if total[a] != total[b] {
			return total[a] > total[b]
		}
		return a < b
	})

	winner := bases[0]
	return winner, len(distinct[winner])
}
