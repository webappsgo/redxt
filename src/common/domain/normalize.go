package domain

import (
	"net"
	"strings"
)

// NormalizeDomainEntry converts an operator-supplied DOMAIN entry into a bare host.
func NormalizeDomainEntry(entry string) string {
	e := strings.TrimSpace(entry)
	if i := strings.Index(e, "://"); i >= 0 {
		scheme := strings.ToLower(e[:i])
		if scheme != "http" && scheme != "https" {
			return ""
		}
		e = e[i+3:]
	}
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	if strings.Contains(e, "@") {
		return ""
	}
	if host, _, err := net.SplitHostPort(e); err == nil {
		e = host
	}
	return strings.TrimSuffix(strings.ToLower(e), ".")
}

// NormalizeList cleans comma-separated DOMAIN entries and removes duplicates.
func NormalizeList(raw string) []string {
	entries, _ := NormalizeListWithChanges(raw)
	return entries
}

// NormalizeListWithChanges cleans DOMAIN entries, removes duplicates and
// returns the original entries whose removal or normalization changed the list.
func NormalizeListWithChanges(raw string) ([]string, []string) {
	seen := make(map[string]struct{})
	var entries []string
	var changed []string
	for _, part := range strings.Split(raw, ",") {
		original := strings.TrimSpace(part)
		host := NormalizeDomainEntry(part)
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			changed = append(changed, original)
			continue
		}
		seen[host] = struct{}{}
		entries = append(entries, host)
		if host != original {
			changed = append(changed, original)
		}
	}
	return entries, changed
}
