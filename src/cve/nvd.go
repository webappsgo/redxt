// Package cve downloads and maintains the NVD vulnerability dataset.
package cve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/webappsgo/redxt/src/retry"
)

const (
	DefaultNVDSource = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	pageSize         = 2000
	maxBodyBytes     = 128 << 20
)

// Updater writes NVD CVE objects to nvd.json and a successful-update marker.
type Updater struct {
	Source      string
	APIKey      string
	Dir         string
	Client      *http.Client
	Now         func() time.Time
	Wait        func(context.Context, time.Duration) error
	RetryPolicy *retry.Policy
	mu          sync.Mutex
	stateMu     sync.RWMutex
	records     map[string]json.RawMessage
	ids         []string
	updatedAt   time.Time
	loaded      bool
	last        time.Time
}

type page struct {
	ResultsPerPage  int               `json:"resultsPerPage"`
	StartIndex      int               `json:"startIndex"`
	TotalResults    int               `json:"totalResults"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

type retryableError struct{ err error }

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

// IsRetryable reports whether an NVD failure matches PART 19's retry list.
func IsRetryable(err error) bool {
	var retryable retryableError
	if errors.As(err, &retryable) || retry.IsRetryable(err) {
		return true
	}
	var registryErr *transport.Error
	return errors.As(err, &registryErr) && retry.IsRetryable(&retry.HTTPStatusError{Status: registryErr.StatusCode})
}

func (u *Updater) retryPolicy() retry.Policy {
	if u.RetryPolicy != nil {
		return *u.RetryPolicy
	}
	return retry.DefaultPolicy()
}

// Load validates and caches the last-good NVD file without requiring a network.
func (u *Updater) Load() error {
	if u.Dir == "" {
		return errors.New("NVD data directory is empty")
	}
	records, err := readRecords(filepath.Join(u.Dir, "nvd.json"))
	if err != nil {
		return err
	}
	updated, _ := readMarker(filepath.Join(u.Dir, "nvd.last_updated"))
	ids := sortedIDs(records)
	u.stateMu.Lock()
	u.records, u.ids, u.updatedAt, u.loaded = records, ids, updated, true
	u.stateMu.Unlock()
	return nil
}

// Lookup returns a copy of one CVE object by its stable NVD identifier.
func (u *Updater) Lookup(id string) (json.RawMessage, bool) {
	u.stateMu.RLock()
	defer u.stateMu.RUnlock()
	record, ok := u.records[id]
	return append(json.RawMessage(nil), record...), ok
}

// Search returns records whose serialized CVE object contains query,
// ordered by identifier, with the total number of matches.
func (u *Updater) Search(query string, offset, limit int) ([]json.RawMessage, int) {
	return u.SearchExcluding(query, offset, limit, nil)
}

// SearchExcluding returns matching CVEs except for the supplied canonical
// IDs. Exclusions are applied before pagination so restricted records do
// not affect either page contents or the reported total.
func (u *Updater) SearchExcluding(query string, offset, limit int, excluded map[string]struct{}) ([]json.RawMessage, int) {
	query = strings.ToLower(strings.TrimSpace(query))
	u.stateMu.RLock()
	defer u.stateMu.RUnlock()
	if offset < 0 {
		offset = 0
	}
	if limit < 0 {
		limit = 0
	}
	results := make([]json.RawMessage, 0)
	total := 0
	for _, id := range u.ids {
		if _, blocked := excluded[id]; blocked {
			continue
		}
		record := u.records[id]
		if query != "" && !strings.Contains(strings.ToLower(string(record)), query) {
			continue
		}
		if total >= offset && (limit == 0 || len(results) < limit) {
			results = append(results, append(json.RawMessage(nil), record...))
		}
		total++
	}
	return results, total
}

// Update fetches all records on first use, or walks bounded modification
// windows after a previous successful update. It replaces the dataset atomically.
func (u *Updater) Update(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Dir == "" {
		return errors.New("NVD data directory is empty")
	}
	source := strings.TrimSpace(u.Source)
	if source == "" {
		source = DefaultNVDSource
	}
	u.Source = source
	if u.Client == nil {
		u.Client = newNVDHTTPClient()
	}
	if u.Now == nil {
		u.Now = func() time.Time { return time.Now().UTC() }
	}
	if u.Wait == nil {
		u.Wait = waitContext
	}
	path := filepath.Join(u.Dir, "nvd.json")
	marker := filepath.Join(u.Dir, "nvd.last_updated")
	originalData, fileErr := os.ReadFile(path)
	hadFile := fileErr == nil
	if fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
		return fmt.Errorf("read existing NVD file: %w", fileErr)
	}
	u.stateMu.RLock()
	previous := cloneRecords(u.records)
	last := u.updatedAt
	loaded := u.loaded
	u.stateMu.RUnlock()
	if !loaded {
		var markerErr error
		last, markerErr = readMarker(marker)
		diskRecords, readErr := readRecords(path)
		if readErr != nil {
			previous = make(map[string]json.RawMessage)
			last = time.Time{}
		} else {
			previous = diskRecords
		}
		if markerErr != nil {
			last = time.Time{}
		}
	}
	now := u.Now().UTC().Truncate(time.Second)
	updates := make(map[string]json.RawMessage)
	if last.IsZero() {
		if err := u.fetchWindow(ctx, updates, time.Time{}, time.Time{}); err != nil {
			return err
		}
	} else {
		start := last.UTC().Add(-time.Minute)
		for start.Before(now) {
			end := start.Add(120 * 24 * time.Hour)
			if end.After(now) {
				end = now
			}
			if err := u.fetchWindow(ctx, updates, start, end); err != nil {
				return err
			}
			start = end
		}
	}
	for id, record := range previous {
		if _, changed := updates[id]; !changed {
			updates[id] = record
		}
	}
	if len(updates) == 0 {
		return errors.New("NVD update returned no CVE records")
	}
	ids := make([]string, 0, len(updates))
	for id := range updates {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	merged := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		merged = append(merged, updates[id])
	}
	data, err := json.Marshal(merged)
	if err != nil || !json.Valid(data) || len(data) == 0 {
		return fmt.Errorf("validate merged NVD data: %w", err)
	}
	if err := os.MkdirAll(u.Dir, 0o750); err != nil {
		return err
	}
	if err := atomicWrite(path, data, 0o640); err != nil {
		return err
	}
	if err := atomicWrite(marker, []byte(now.Format(time.RFC3339)+"\n"), 0o640); err != nil {
		if hadFile {
			err = errors.Join(err, atomicWrite(path, originalData, 0o640))
		} else {
			err = errors.Join(err, os.Remove(path))
		}
		return err
	}
	u.stateMu.Lock()
	u.records, u.ids, u.updatedAt, u.loaded = updates, ids, now, true
	u.stateMu.Unlock()
	return nil
}

func cloneRecords(records map[string]json.RawMessage) map[string]json.RawMessage {
	copy := make(map[string]json.RawMessage, len(records))
	for id, record := range records {
		copy[id] = append(json.RawMessage(nil), record...)
	}
	return copy
}

func sortedIDs(records map[string]json.RawMessage) []string {
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// HealthStatus reports the NVD check as error when no valid dataset exists,
// degraded when the copy is stale or has no freshness marker, and ok otherwise.
func (u *Updater) HealthStatus(now time.Time) string {
	u.stateMu.RLock()
	defer u.stateMu.RUnlock()
	if !u.loaded || len(u.records) == 0 {
		return "error"
	}
	if u.updatedAt.IsZero() || now.UTC().Sub(u.updatedAt) > 72*time.Hour || u.updatedAt.After(now.UTC()) {
		return "degraded"
	}
	return "ok"
}

func (u *Updater) fetchWindow(ctx context.Context, records map[string]json.RawMessage, start, end time.Time) error {
	for offset := 0; ; {
		if err := u.throttle(ctx); err != nil {
			return err
		}
		endpoint, err := url.Parse(u.Source)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
			return errors.New("NVD source must be a public HTTPS URL without userinfo")
		}
		query := endpoint.Query()
		query.Set("resultsPerPage", strconv.Itoa(pageSize))
		query.Set("startIndex", strconv.Itoa(offset))
		if !start.IsZero() {
			query.Set("lastModStartDate", start.UTC().Format("2006-01-02T15:04:05.000"))
			query.Set("lastModEndDate", end.UTC().Format("2006-01-02T15:04:05.000"))
		}
		endpoint.RawQuery = query.Encode()
		client := *u.Client
		client.Timeout = 5 * time.Minute
		policy := u.retryPolicy()
		policy.Retryable = IsRetryable
		var body []byte
		err = retry.DoHTTPRead(ctx, &client, policy, func() (*http.Request, error) {
			req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
			if requestErr != nil {
				return nil, requestErr
			}
			if u.APIKey != "" {
				req.Header.Set("apiKey", u.APIKey)
			}
			return req, nil
		}, func(resp *http.Response) error {
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return fmt.Errorf("NVD returned HTTP %d: %w", resp.StatusCode, retry.HTTPError(resp))
			}
			var readErr error
			body, readErr = io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
			if readErr != nil {
				return fmt.Errorf("read NVD page: %w", readErr)
			}
			if len(body) > maxBodyBytes {
				return errors.New("NVD page exceeds size limit")
			}
			if resp.ContentLength >= 0 && int64(len(body)) < resp.ContentLength {
				return retryableError{errors.New("NVD response body was short")}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("request NVD page: %w", err)
		}
		var result page
		if err := json.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("parse NVD page: %w", err)
		}
		expected := result.TotalResults - offset
		if expected > pageSize {
			expected = pageSize
		}
		if expected < 0 || result.StartIndex != offset || result.ResultsPerPage != pageSize || len(result.Vulnerabilities) != expected {
			return errors.New("NVD page is incomplete")
		}
		for _, item := range result.Vulnerabilities {
			var envelope struct {
				CVE json.RawMessage `json:"cve"`
			}
			if err := json.Unmarshal(item, &envelope); err != nil || len(envelope.CVE) == 0 || !json.Valid(envelope.CVE) {
				return errors.New("NVD page contains an invalid CVE object")
			}
			var identity struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(envelope.CVE, &identity); err != nil || identity.ID == "" {
				return errors.New("NVD page contains a CVE without an id")
			}
			records[identity.ID] = append(json.RawMessage(nil), envelope.CVE...)
		}
		next := offset + len(result.Vulnerabilities)
		if next >= result.TotalResults {
			return nil
		}
		if next <= offset {
			return errors.New("NVD pagination did not advance")
		}
		offset = next
	}
}

func newNVDHTTPClient() *http.Client {
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("NVD source hostname has no public addresses")
		}
		for _, ip := range ips {
			if !isPublicAddress(ip) {
				return nil, errors.New("NVD source resolves to a restricted address")
			}
		}
		var lastErr error
		for _, ip := range ips {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return connection, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many NVD redirects")
			}
			if req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil || req.URL.Fragment != "" {
				return errors.New("NVD redirect has a disallowed URL")
			}
			return nil
		},
	}
}

func isPublicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	blockedPrefixes := []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}
	for _, rawPrefix := range blockedPrefixes {
		if netip.MustParsePrefix(rawPrefix).Contains(ip) {
			return false
		}
	}
	return true
}

func (u *Updater) throttle(ctx context.Context) error {
	minimum := 6 * time.Second
	if u.APIKey != "" {
		minimum = 600 * time.Millisecond
	}
	if !u.last.IsZero() {
		if wait := minimum - u.Now().Sub(u.last); wait > 0 {
			if err := u.Wait(ctx, wait); err != nil {
				return err
			}
		}
	}
	u.last = u.Now()
	return nil
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func readMarker(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	value, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, fmt.Errorf("parse NVD freshness marker: %w", err)
	}
	return value.UTC(), nil
}

func readRecords(path string) (map[string]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []json.RawMessage
	if err := json.Unmarshal(data, &list); err != nil || len(list) == 0 {
		return nil, errors.New("stored NVD dataset is invalid")
	}
	result := make(map[string]json.RawMessage, len(list))
	for _, raw := range list {
		var record struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &record); err != nil || record.ID == "" {
			return nil, errors.New("stored NVD dataset contains an invalid record")
		}
		result[record.ID] = append(json.RawMessage(nil), raw...)
	}
	return result, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nvd-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
