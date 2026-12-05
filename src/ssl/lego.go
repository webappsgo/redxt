package ssl

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns"
)

var legoEnvironmentMu sync.Mutex

var providerVariablePattern = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)

// NewDNSProvider constructs a lego DNS provider while exposing credentials
// only for the duration of lego's constructor call.
func NewDNSProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return nil, fmt.Errorf("ssl: DNS provider name is required")
	}
	legoEnvironmentMu.Lock()
	defer legoEnvironmentMu.Unlock()

	previous := make(map[string]struct {
		value string
		found bool
	}, len(credentials))
	for key, value := range credentials {
		key = strings.TrimSpace(key)
		if key == "" || strings.ContainsAny(key, "=\x00") {
			return nil, fmt.Errorf("ssl: DNS credential variable name is invalid")
		}
		old, found := os.LookupEnv(key)
		previous[key] = struct {
			value string
			found bool
		}{old, found}
		if err := os.Setenv(key, value); err != nil {
			restoreLegoEnvironment(previous)
			return nil, fmt.Errorf("ssl: configure DNS credential variable %s", key)
		}
	}
	defer restoreLegoEnvironment(previous)

	provider, err := dns.NewDNSChallengeProviderByName(name)
	if err != nil {
		return nil, safeDNSProviderError(name, err, credentials)
	}
	return provider, nil
}

func safeDNSProviderError(name string, providerErr error, credentials map[string]string) error {
	message := providerErr.Error()
	for _, entry := range os.Environ() {
		_, value, ok := strings.Cut(entry, "=")
		if ok && value != "" {
			message = strings.ReplaceAll(message, value, "[redacted]")
		}
	}
	for _, value := range credentials {
		if value != "" {
			message = strings.ReplaceAll(message, value, "[redacted]")
		}
	}
	seen := make(map[string]struct{})
	for _, variable := range providerVariablePattern.FindAllString(message, -1) {
		seen[variable] = struct{}{}
	}
	variables := make([]string, 0, len(seen))
	for variable := range seen {
		variables = append(variables, variable)
	}
	sort.Strings(variables)
	if len(variables) > 0 {
		return fmt.Errorf("ssl: DNS provider %q configuration failed for variable(s): %s", name, strings.Join(variables, ", "))
	}
	return fmt.Errorf("ssl: DNS provider %q configuration failed", name)
}

// DNSProviderVariableNames returns only lego credential names from a
// sanitized provider-construction error.
func DNSProviderVariableNames(providerErr error) []string {
	if providerErr == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, variable := range providerVariablePattern.FindAllString(providerErr.Error(), -1) {
		seen[variable] = struct{}{}
	}
	variables := make([]string, 0, len(seen))
	for variable := range seen {
		variables = append(variables, variable)
	}
	sort.Strings(variables)
	return variables
}

// DNSProviderNames returns the provider identifiers supported by the linked
// lego v5 DNS registry.
func DNSProviderNames() []string {
	return dns.GetProviderCodes()
}

func restoreLegoEnvironment(previous map[string]struct {
	value string
	found bool
}) {
	for key, item := range previous {
		if item.found {
			_ = os.Setenv(key, item.value)
		} else {
			_ = os.Unsetenv(key)
		}
	}
}
