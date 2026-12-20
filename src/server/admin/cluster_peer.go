package admin

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ClusterPeerHTTPClient returns an HTTPS client pinned to a validated public
// address for one cluster-node origin. Redirects and proxy environment values
// are ignored so a peer cannot redirect content requests to another host.
func ClusterPeerHTTPClient(ctx context.Context, raw string) (*http.Client, *url.URL, error) {
	origin, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || origin == nil || origin.Scheme != "https" || origin.Host == "" ||
		origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		return nil, nil, errors.New("admin: invalid cluster peer origin")
	}
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	if net.ParseIP(host) != nil || strings.Contains(host, ":") || !strings.Contains(host, ".") || isInternalClusterHostname(host) {
		return nil, nil, errors.New("admin: cluster peer origin must use a public DNS name")
	}
	port := origin.Port()
	if port == "" {
		port = "443"
	} else if number, parseErr := strconv.Atoi(port); parseErr != nil || number < 1 || number > 65535 {
		return nil, nil, errors.New("admin: invalid cluster peer port")
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIP(lookupCtx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, nil, errors.New("admin: cluster peer origin does not resolve")
	}
	for _, address := range addresses {
		if !globallyReachableClusterIP(address) {
			return nil, nil, errors.New("admin: cluster peer origin resolves to a non-public address")
		}
	}
	address := net.JoinHostPort(addresses[0].String(), port)
	transport := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		TLSClientConfig:       &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, requested string) (net.Conn, error) {
			requestedHost, requestedPort, err := net.SplitHostPort(requested)
			if err != nil || !strings.EqualFold(requestedHost, host) || requestedPort != port {
				return nil, errors.New("admin: unexpected cluster peer dial target")
			}
			return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", address)
		},
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, origin, nil
}
