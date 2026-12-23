package rdapclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/retry"
)

const (
	bootstrapURL = "https://data.iana.org/rdap/dns.json"
	maxResponse  = 1 << 20
	requestLimit = 8 * time.Second
	bootstrapTTL = 24 * time.Hour
)

type Client struct {
	mu                   sync.Mutex
	httpClient           *http.Client
	bootstrapURL         string
	allowNonStandardPort bool
	bootstrapAt          time.Time
	services             map[string][]string
}

type rdapDomain struct {
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
}

var defaultClient = &Client{}

var ErrNoRegistry = errors.New("no RDAP registry service is published for the domain TLD")

// DomainExpiry returns the registration expiry from the registry selected by
// IANA's current RDAP DNS bootstrap document.
func DomainExpiry(ctx context.Context, domain string) (time.Time, error) {
	return defaultClient.DomainExpiry(ctx, domain)
}

func (c *Client) DomainExpiry(ctx context.Context, domain string) (time.Time, error) {
	registrable, err := registrableDomain(domain)
	if err != nil {
		return time.Time{}, err
	}
	serviceMap, err := c.registryServices(ctx)
	if err != nil {
		return time.Time{}, err
	}
	tld := strings.ToLower(registrable[strings.LastIndexByte(registrable, '.')+1:])
	endpoints := serviceMap[tld]
	if len(endpoints) == 0 {
		return time.Time{}, fmt.Errorf("%w: %s", ErrNoRegistry, tld)
	}
	var lastErr error
	for _, endpoint := range endpoints {
		requestURL, err := rdapDomainURLWithPort(endpoint, registrable, c.allowNonStandardPort)
		if err != nil {
			lastErr = err
			continue
		}
		var result rdapDomain
		if err := c.getJSON(ctx, requestURL, &result); err != nil {
			lastErr = err
			continue
		}
		for _, event := range result.Events {
			if !strings.EqualFold(strings.TrimSpace(event.Action), "expiration") {
				continue
			}
			expires, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(event.Date))
			if parseErr != nil {
				lastErr = fmt.Errorf("registry returned an invalid RDAP expiration date")
				break
			}
			return expires.UTC(), nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("registry response has no expiration event")
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable RDAP registry endpoint")
	}
	return time.Time{}, lastErr
}

func registrableDomain(domain string) (string, error) {
	name := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil || ascii == "" || strings.Contains(ascii, "/") {
		return "", fmt.Errorf("invalid domain name for RDAP lookup")
	}
	registrable, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(ascii))
	if err != nil {
		return "", fmt.Errorf("domain has no registrable public suffix")
	}
	return registrable, nil
}

// RegistrableDomain returns the ASCII eTLD+1 used for registry lookups.
func RegistrableDomain(domain string) (string, error) {
	return registrableDomain(domain)
}

// HasICANNSuffix reports whether the domain ends in an ICANN public suffix.
func HasICANNSuffix(domain string) bool {
	_, icann := publicsuffix.PublicSuffix(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	return icann
}

func rdapDomainURL(endpoint, domain string) (string, error) {
	return rdapDomainURLWithPort(endpoint, domain, false)
}

func rdapDomainURLWithPort(endpoint, domain string, allowNonStandardPort bool) (string, error) {
	base, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return "", fmt.Errorf("invalid RDAP bootstrap endpoint")
	}
	base.Scheme = strings.ToLower(base.Scheme)
	if base.Scheme == "http" {
		base.Scheme = "https"
		if base.Port() == "80" {
			base.Host = base.Hostname()
		}
	}
	if base.Scheme != "https" || !allowNonStandardPort && base.Port() != "" && base.Port() != "443" {
		return "", fmt.Errorf("RDAP registry endpoint must use HTTPS on port 443")
	}
	base.Path = strings.TrimSuffix(base.Path, "/") + "/domain/" + url.PathEscape(domain)
	return base.String(), nil
}

func (c *Client) registryServices(ctx context.Context) (map[string][]string, error) {
	c.mu.Lock()
	if time.Since(c.bootstrapAt) < bootstrapTTL && len(c.services) > 0 {
		services := c.services
		c.mu.Unlock()
		return services, nil
	}
	c.mu.Unlock()
	var document struct {
		Services [][][]string `json:"services"`
	}
	target := c.bootstrapURL
	if target == "" {
		target = bootstrapURL
	}
	if err := c.getJSON(ctx, target, &document); err != nil {
		return nil, fmt.Errorf("retrieve IANA RDAP bootstrap: %w", err)
	}
	services := make(map[string][]string)
	for _, service := range document.Services {
		if len(service) != 2 {
			continue
		}
		for _, tld := range service[0] {
			key := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
			if key == "" {
				continue
			}
			for _, endpoint := range service[1] {
				if _, err := rdapDomainURLWithPort(endpoint, "example.com", c.allowNonStandardPort); err == nil {
					services[key] = append(services[key], endpoint)
				}
			}
		}
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("IANA RDAP bootstrap has no HTTPS-compatible services")
	}
	c.mu.Lock()
	if time.Since(c.bootstrapAt) >= bootstrapTTL || len(c.services) == 0 {
		c.services, c.bootstrapAt = services, time.Now()
	}
	services = c.services
	c.mu.Unlock()
	return services, nil
}

func (c *Client) getJSON(ctx context.Context, target string, destination any) error {
	client := c.httpClient
	if client == nil {
		client = secureHTTPClient()
	}
	requestCtx, cancel := context.WithTimeout(ctx, requestLimit)
	defer cancel()
	var content []byte
	err := retry.DoHTTPRead(requestCtx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		request, requestErr := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if requestErr != nil {
			return nil, fmt.Errorf("create RDAP request: %w", requestErr)
		}
		request.Header.Set("Accept", "application/rdap+json, application/json")
		request.Header.Set("User-Agent", version.UserAgent())
		return request, nil
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("RDAP service returned HTTP %d", response.StatusCode)
		}
		mediaType := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]))
		if mediaType != "application/rdap+json" && mediaType != "application/json" {
			return fmt.Errorf("RDAP service returned an unsupported content type")
		}
		var readErr error
		content, readErr = io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
		if readErr != nil {
			return fmt.Errorf("read RDAP response: %w", readErr)
		}
		if len(content) > maxResponse {
			return fmt.Errorf("RDAP response exceeds its size limit")
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("RDAP request failed: %w", err)
	}
	if err := json.Unmarshal(content, destination); err != nil {
		return fmt.Errorf("decode RDAP response: %w", err)
	}
	return nil
}

func secureHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || net.ParseIP(host) != nil || host == "" {
				return nil, fmt.Errorf("RDAP endpoint host is invalid")
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("RDAP endpoint host could not be resolved")
			}
			for _, ip := range ips {
				if !rdapPublicIP(ip) {
					return nil, fmt.Errorf("RDAP endpoint resolves to a restricted address")
				}
			}
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   requestLimit,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 || request.URL.Scheme != "https" || request.URL.User != nil {
				return http.ErrUseLastResponse
			}
			if port := request.URL.Port(); port != "" && port != "443" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func rdapPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, value := range []string{
		"100.64.0.0/10", "168.63.129.16/32", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/23",
		"2001:db8::/32", "2001:10::/28", "3fff::/20", "fec0::/10",
	} {
		if netip.MustParsePrefix(value).Contains(ip) {
			return false
		}
	}
	return true
}
