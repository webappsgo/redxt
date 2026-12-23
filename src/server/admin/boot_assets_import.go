package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

var bootAssetBlockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:10::/28"),
}

// openBootAssetImport accepts only direct HTTP(S) downloads from public hosts.
// DNS results are validated once and pinned for the connection to prevent a
// rebinding response from reaching a private or local service.
func openBootAssetImport(ctx context.Context, rawURL string, maxBytes int64) (*http.Response, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed == nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, "", errors.New("admin: import URL is invalid")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, "", errors.New("admin: import URL scheme must be HTTP or HTTPS")
	}
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else if parsed.Scheme == "https" && port != "443" || parsed.Scheme == "http" && port != "80" {
		return nil, "", errors.New("admin: import URL port is not allowed")
	}
	if maxBytes <= 0 {
		return nil, "", errors.New("admin: import size limit must be positive")
	}
	ipAddresses, err := publicBootAssetAddresses(ctx, parsed.Hostname())
	if err != nil {
		return nil, "", err
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		ResponseHeaderTimeout: 30 * time.Second,
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			requestHost, requestPort, splitErr := net.SplitHostPort(address)
			if splitErr != nil || !strings.EqualFold(strings.TrimSuffix(requestHost, "."), host) || requestPort != port {
				return nil, errors.New("admin: import destination changed")
			}
			var lastErr error
			for _, ip := range ipAddresses {
				conn, dialErr := dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", errors.New("admin: create import request")
	}
	response, err := retry.DoHTTP(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return request.Clone(ctx), nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("admin: boot asset import failed: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, "", errors.New("admin: import server did not return a successful response")
	}
	if response.ContentLength > maxBytes {
		_ = response.Body.Close()
		return nil, "", errBootAssetTooLarge
	}
	return response, host, nil
}

func publicBootAssetAddresses(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicBootAssetIP(ip) {
			return nil, errors.New("admin: import host is not publicly routable")
		}
		return []net.IP{ip}, nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("admin: import host could not be resolved")
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		if !isPublicBootAssetIP(address.IP) {
			return nil, errors.New("admin: import host resolves to a non-public address")
		}
		ips = append(ips, address.IP)
	}
	return ips, nil
}

func isPublicBootAssetIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	address, err := netip.ParseAddr(ip.String())
	if err != nil {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	for _, prefix := range bootAssetBlockedNetworks {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}
