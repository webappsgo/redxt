package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/retry"
)

// HTTPClient wraps net/http with the identity and timeout rules AI.md
// PART 33 requires: the User-Agent always names the compiled project,
// never the (possibly renamed) binary, and every request carries the
// resolved bearer token.
type HTTPClient struct {
	BaseURL     string
	Token       string
	Language    string
	client      *http.Client
	retryPolicy retry.Policy
}

func (c *HTTPClient) outputLanguage() string {
	return i18n.ResolveOutputLanguage(c.Language, "")
}

// PostJSON sends an authenticated JSON request and decodes its JSON response.
func (c *HTTPClient) PostJSON(ctx context.Context, path string, body, out any) (*http.Response, error) {
	if c.BaseURL == "" {
		return nil, fmt.Errorf("no server configured (use --server or set server.primary in agent.yml)")
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", c.outputLanguage())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp, nil
}

// NewHTTPClient builds an HTTPClient for baseURL, trimming any trailing
// slash so path joins never produce a double slash.
func NewHTTPClient(baseURL, token string) *HTTPClient {
	return &HTTPClient{
		BaseURL:     strings.TrimRight(baseURL, "/"),
		Token:       token,
		Language:    i18n.ResolveOutputLanguage("", ""),
		client:      &http.Client{Timeout: 30 * time.Second},
		retryPolicy: retry.DefaultPolicy(),
	}
}

// GetContext issues a GET request with a caller-controlled deadline.
func (c *HTTPClient) GetContext(ctx context.Context, path string, out any) (*http.Response, error) {
	if c.BaseURL == "" {
		return nil, fmt.Errorf("no server configured (use --server or set server.primary in agent.yml)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", c.outputLanguage())
	req.Header.Set("Authorization", "Bearer "+c.Token)
	return c.sendGet(req, out)
}

// Get issues a GET request against path (which must start with "/") and
// decodes a JSON response into out.
func (c *HTTPClient) Get(path string, out any) (*http.Response, error) {
	if c.BaseURL == "" {
		return nil, fmt.Errorf("no server configured (use --server or set server.primary in agent.yml)")
	}

	req, err := http.NewRequest(http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", c.outputLanguage())
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	return c.sendGet(req, out)
}

func (c *HTTPClient) sendGet(req *http.Request, out any) (*http.Response, error) {
	var response *http.Response
	var body []byte
	err := retry.DoWithPolicy(req.Context(), c.retryPolicy, func() error {
		attempt := req.Clone(req.Context())
		resp, err := c.client.Do(attempt)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return fmt.Errorf("read response: %w", err)
		}
		response, body = resp, data
		switch resp.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return retry.HTTPError(resp)
		}
		return nil
	})
	if response == nil {
		return nil, err
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	defer func() { _ = response.Body.Close() }()
	if out != nil {
		if decodeErr := json.NewDecoder(response.Body).Decode(out); decodeErr != nil {
			return response, fmt.Errorf("decode response: %w", decodeErr)
		}
	}
	return response, nil
}
