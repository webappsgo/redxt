package startup

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/retry"
	"github.com/webappsgo/redxt/src/security"
)

const maxClusterPrimaryHops = 3
const maxClusterBootstrapResponse = 4 << 20

var errClusterIdentityStandalone = errors.New("cluster identity is standalone")

type clusterIdentity struct {
	InstanceID string  `json:"instance_id"`
	NodeID     string  `json:"node_id"`
	ClusterID  *string `json:"cluster_id"`
	Role       string  `json:"role"`
	PrimaryURL string  `json:"primary_url"`
	JoinURL    string  `json:"join_url"`
}

func resolveClusterPrimary(ctx context.Context, client *http.Client, target, apiBase, key, instanceID string) (clusterIdentity, bool, error) {
	if client == nil {
		client = clusterJoinHTTPClient()
	}
	current := strings.TrimRight(target, "/")
	visited := make(map[string]struct{}, maxClusterPrimaryHops+1)
	for hops := 0; ; hops++ {
		if _, exists := visited[current]; exists {
			return clusterIdentity{}, false, errors.New("cluster identity primary route loop")
		}
		visited[current] = struct{}{}
		identity, err := fetchClusterIdentity(ctx, client, current, apiBase, key)
		if err != nil {
			return clusterIdentity{}, false, err
		}
		if identity.InstanceID == instanceID {
			return identity, true, nil
		}
		switch identity.Role {
		case "primary":
			if err := validateClusterJoinEndpoint(ctx, identity.JoinURL); err != nil {
				return clusterIdentity{}, false, fmt.Errorf("primary returned an invalid join URL: %w", err)
			}
			return identity, false, nil
		case "member":
			if hops >= maxClusterPrimaryHops {
				return clusterIdentity{}, false, errors.New("cluster identity exceeded the three-primary-hop limit")
			}
			if err := validateClusterJoinURL(ctx, identity.PrimaryURL); err != nil {
				return clusterIdentity{}, false, fmt.Errorf("member returned an invalid primary URL: %w", err)
			}
			current = strings.TrimRight(identity.PrimaryURL, "/")
		case "standalone":
			return clusterIdentity{}, false, errClusterIdentityStandalone
		default:
			return clusterIdentity{}, false, errors.New("cluster identity returned an unknown role")
		}
	}
}

func fetchClusterIdentity(ctx context.Context, client *http.Client, target, apiBase, key string) (clusterIdentity, error) {
	if err := validateClusterJoinURL(ctx, target); err != nil {
		return clusterIdentity{}, fmt.Errorf("invalid cluster identity URL: %w", err)
	}
	u, err := url.Parse(target)
	if err != nil {
		return clusterIdentity{}, errors.New("invalid cluster identity URL")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.Trim(apiBase, "/") + "/server/cluster/identity"
	u.RawPath = ""
	requestURL := u.String()
	response, err := retry.DoHTTP(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if requestErr != nil {
			return nil, requestErr
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return clusterIdentity{}, errors.New("cluster identity request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return clusterIdentity{}, fmt.Errorf("cluster identity returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool            `json:"ok"`
		Data clusterIdentity `json:"data"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	if err := decoder.Decode(&envelope); err != nil || !envelope.OK {
		return clusterIdentity{}, errors.New("cluster identity response was invalid")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return clusterIdentity{}, errors.New("cluster identity response had trailing data")
	}
	if !validClusterInstanceID(envelope.Data.InstanceID) || envelope.Data.Role != "primary" && envelope.Data.Role != "member" && envelope.Data.Role != "standalone" {
		return clusterIdentity{}, errors.New("cluster identity returned an invalid process ID")
	}
	return envelope.Data, nil
}

func requestClusterBootstrap(ctx context.Context, client *http.Client, joinURL, key, version, hostname string) (security.ClusterBootstrapInput, error) {
	if client == nil {
		client = clusterJoinHTTPClient()
	}
	if err := validateClusterJoinEndpoint(ctx, joinURL); err != nil {
		return security.ClusterBootstrapInput{}, fmt.Errorf("invalid cluster join URL: %w", err)
	}
	body, err := json.Marshal(struct {
		Token    string `json:"token"`
		Version  string `json:"version"`
		Hostname string `json:"hostname"`
	}{Version: version, Hostname: hostname})
	if err != nil {
		return security.ClusterBootstrapInput{}, errors.New("could not encode cluster join request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, joinURL, strings.NewReader(string(body)))
	if err != nil {
		return security.ClusterBootstrapInput{}, errors.New("could not create cluster join request")
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return security.ClusterBootstrapInput{}, errors.New("cluster join request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return security.ClusterBootstrapInput{}, fmt.Errorf("cluster join returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool                             `json:"ok"`
		Data security.ClusterBootstrapPayload `json:"data"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, maxClusterBootstrapResponse))
	if err := decoder.Decode(&envelope); err != nil || !envelope.OK {
		return security.ClusterBootstrapInput{}, errors.New("cluster join response was invalid")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return security.ClusterBootstrapInput{}, errors.New("cluster join response had trailing data")
	}
	input, err := security.DecryptClusterBootstrap(key, hostname, envelope.Data)
	if err != nil {
		return security.ClusterBootstrapInput{}, fmt.Errorf("decrypt cluster bootstrap response: %w", err)
	}
	return input, nil
}

func validateClusterJoinURL(ctx context.Context, raw string) error {
	return validateClusterURL(ctx, raw, false)
}

func validateClusterJoinEndpoint(ctx context.Context, raw string) error {
	return validateClusterURL(ctx, raw, true)
}

func validateClusterURL(ctx context.Context, raw string, allowPath bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("expected an absolute HTTP(S) URL without credentials, query, or fragment")
	}
	if !allowPath && u.Path != "" && u.Path != "/" {
		return errors.New("expected an origin URL without a path")
	}
	if allowPath && !strings.HasPrefix(u.Path, "/api/") {
		return errors.New("expected a cluster join API path")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
	default:
		return errors.New("expected HTTPS, or HTTP for a private target")
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() {
			return nil
		}
		return errors.New("plain HTTP is allowed only for private targets")
	}
	if !strings.Contains(host, ".") || strings.EqualFold(host, "localhost") {
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("plain HTTP target could not be verified as private")
	}
	for _, address := range addresses {
		if !address.IP.IsPrivate() && !address.IP.IsLoopback() {
			return errors.New("plain HTTP is allowed only for private targets")
		}
	}
	return nil
}

func clusterJoinHTTPClient() *http.Client {
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func validClusterInstanceID(value string) bool {
	if len(value) != 32 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16 && value == strings.ToLower(value)
}
