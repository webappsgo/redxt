// Package serverresolve validates candidate server URLs using the public
// project autodiscovery endpoint before clients attach credentials.
package serverresolve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

const maxDiscoveryBytes = 1 << 20

// Candidate is one ordered server source. Explicit candidates fail closed;
// configured and compiled defaults may fall through to the next source.
type Candidate struct {
	URL      string
	Source   string
	Explicit bool
}

// Document contains the public fields clients need from autodiscovery.
type Document struct {
	APIVersion string
	Name       string
	Version    string
}

// Resolve returns the first candidate that identifies this project and the
// candidates attempted before it. An invalid explicit source is an error.
func Resolve(ctx context.Context, candidates []Candidate, project string, client *http.Client) (string, []string, error) {
	return ResolveWithLanguage(ctx, candidates, project, client, "")
}

// ResolveWithLanguage sends the caller's resolved language on autodiscovery requests.
func ResolveWithLanguage(ctx context.Context, candidates []Candidate, project string, client *http.Client, language string) (string, []string, error) {
	var tried []string
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate.URL) == "" {
			continue
		}
		resolved, _, err := DiscoverWithLanguage(ctx, candidate.URL, project, client, language)
		if err == nil {
			return resolved, tried, nil
		}
		safeURL := redactCandidateURL(candidate.URL)
		tried = append(tried, fmt.Sprintf("%s (%s)", candidate.Source, safeURL))
		if candidate.Explicit {
			return "", tried, fmt.Errorf("%s server %q failed autodiscovery: %w", candidate.Source, safeURL, err)
		}
	}
	return "", tried, nil
}

func redactCandidateURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "[invalid URL]"
	}
	if parsed.User != nil {
		parsed.User = url.User("xxxxx")
	}
	if parsed.RawQuery != "" {
		values, err := url.ParseQuery(parsed.RawQuery)
		if err != nil {
			parsed.RawQuery = "xxxxx"
		} else {
			for key, entries := range values {
				for i := range entries {
					entries[i] = "xxxxx"
				}
				values[key] = entries
			}
			parsed.RawQuery = values.Encode()
		}
	}
	if parsed.Fragment != "" {
		parsed.Fragment = "xxxxx"
	}
	return parsed.String()
}

// DomainURL converts the documented DOMAIN and optional PORT environment
// values into a candidate URL. A full URL takes precedence over PORT.
func DomainURL(domain, port string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return "", nil
	}
	if strings.Contains(domain, "://") {
		return domain, nil
	}
	if net.ParseIP(domain) != nil && strings.Contains(domain, ":") {
		domain = "[" + domain + "]"
	}
	if port == "" {
		return "https://" + domain, nil
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 {
		return "", errors.New("PORT must be between 1 and 65535")
	}
	scheme := "https"
	if parsedPort == 80 {
		scheme = "http"
	}
	return scheme + "://" + domain + ":" + strconv.Itoa(parsedPort), nil
}

// Verify confirms that rawURL serves this project's autodiscovery document.
// Requests deliberately carry no credentials because the candidate is not
// trusted until this check succeeds.
func Verify(ctx context.Context, rawURL, project string, client *http.Client) (string, error) {
	base, _, err := Discover(ctx, rawURL, project, client)
	return base, err
}

// Discover confirms the project identity and returns the discovery metadata.
// Requests deliberately carry no credentials until the candidate is trusted.
func Discover(ctx context.Context, rawURL, project string, client *http.Client) (string, Document, error) {
	return DiscoverWithLanguage(ctx, rawURL, project, client, "")
}

// DiscoverWithLanguage sends the caller's resolved language on autodiscovery requests.
func DiscoverWithLanguage(ctx context.Context, rawURL, project string, client *http.Client, language string) (string, Document, error) {
	rawURL = strings.TrimSpace(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", Document{}, errors.New("server URL must be an HTTP(S) origin without credentials, query, or fragment")
	}
	base := strings.TrimRight(parsed.String(), "/")
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/autodiscover", nil)
	if err != nil {
		return "", Document{}, errors.New("invalid server discovery request")
	}
	request.Header.Set("Accept", "application/json")
	if strings.TrimSpace(language) != "" {
		request.Header.Set("Accept-Language", language)
	}
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	var documentBytes []byte
	err = retry.DoHTTPRead(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return request.Clone(ctx), nil
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("server autodiscovery returned HTTP %d", response.StatusCode)
		}
		var readErr error
		documentBytes, readErr = io.ReadAll(io.LimitReader(response.Body, maxDiscoveryBytes+1))
		if readErr != nil {
			return readErr
		}
		if len(documentBytes) > maxDiscoveryBytes {
			return errors.New("server autodiscovery document exceeds size limit")
		}
		return nil
	})
	if err != nil {
		return "", Document{}, fmt.Errorf("server autodiscovery failed: %w", err)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			API struct {
				CurrentVersion string `json:"current_version"`
			} `json:"api"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(documentBytes, &envelope); err != nil {
		return "", Document{}, errors.New("server returned an invalid autodiscovery document")
	}
	if !envelope.OK || envelope.Data.Name != project {
		return "", Document{}, fmt.Errorf("server autodiscovery does not identify project %q", project)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""
	return strings.TrimRight(parsed.String(), "/"), Document{
		APIVersion: envelope.Data.API.CurrentVersion,
		Name:       envelope.Data.Name,
		Version:    envelope.Data.Version,
	}, nil
}
