package security

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

// ResolveResearcherPublicKey validates a pasted armored key or downloads one
// from an HTTPS URL while rejecting private-address SSRF targets.
func ResolveResearcherPublicKey(ctx context.Context, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	armored := value
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Port() != "" && parsed.Port() != "443" {
			return "", fmt.Errorf("security: invalid researcher key URL")
		}
		transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("security: researcher key host lookup failed")
			}
			for _, candidate := range ips {
				ip := candidate.IP
				if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
					return nil, fmt.Errorf("security: researcher key host resolves to a non-public address")
				}
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		}}
		client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var content []byte
		err = retry.DoHTTPRead(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
		}, func(response *http.Response) error {
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("security: researcher key URL returned HTTP %d", response.StatusCode)
			}
			var readErr error
			content, readErr = io.ReadAll(io.LimitReader(response.Body, 16385))
			if readErr != nil {
				return readErr
			}
			if len(content) > 16384 {
				return fmt.Errorf("security: researcher public key exceeds 16384 bytes")
			}
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("security: retrieve researcher public key: %w", err)
		}
		armored = string(content)
	}
	if _, err := PGPFingerprint(armored); err != nil {
		return "", err
	}
	return armored, nil
}
