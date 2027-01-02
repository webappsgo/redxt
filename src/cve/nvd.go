// Package cve downloads and maintains vulnerability datasets.
package cve

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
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
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

const (
	DefaultNVDSource = "https://nvd.nist.gov/feeds/json/cve/2.0"
	maxFeedBytes     = 1 << 30
	maxMetaBytes     = 64 << 10
)

// Updater writes validated NVD CVE objects and their freshness marker.
type Updater struct {
	Source      string
	Dir         string
	Client      *http.Client
	Now         func() time.Time
	Warnf       func(string, ...any)
	RetryPolicy *retry.Policy
	mu          sync.Mutex
	stateMu     sync.RWMutex
	records     map[string]json.RawMessage
	ids         []string
	updatedAt   time.Time
	loaded      bool
	lastFailure failureClass
}

type failureClass uint8

const (
	failureTransient failureClass = iota + 1
	failureGone
	failureConfiguration
)

type feedError struct {
	class failureClass
	err   error
}

func (e *feedError) Error() string { return e.err.Error() }
func (e *feedError) Unwrap() error { return e.err }

type feedMetadata struct {
	SHA256 string `json:"-"`
}

type nvdFeed struct {
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdRecord struct {
	ID         string `json:"id"`
	Published  string `json:"published"`
	LastChange string `json:"lastModified"`
}

type retryableError struct{ err error }

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

// IsRetryable includes every 5xx response for the scheduled NVD feed task.
func IsRetryable(err error) bool {
	var tagged retryableError
	if errors.As(err, &tagged) || retry.IsRetryable(err) {
		return true
	}
	var status interface{ HTTPStatusCode() int }
	if errors.As(err, &status) {
		return status.HTTPStatusCode() >= 500 && status.HTTPStatusCode() <= 599
	}
	return false
}

func (u *Updater) retryPolicy() retry.Policy {
	policy := retry.DefaultPolicy()
	if u.RetryPolicy != nil {
		policy = *u.RetryPolicy
	}
	policy.Retryable = IsRetryable
	return policy
}

// Load validates and caches the last-good NVD file without network access.
func (u *Updater) Load() error {
	if u.Dir == "" {
		return errors.New("NVD data directory is empty")
	}
	records, err := readRecords(filepath.Join(u.Dir, "nvd.json"))
	if err != nil {
		return err
	}
	updated, _ := readMarker(filepath.Join(u.Dir, ".last_updated"))
	u.stateMu.Lock()
	u.records, u.ids, u.updatedAt, u.loaded, u.lastFailure = records, sortedIDs(records), updated, true, 0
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

// SearchExcluding filters restricted records before pagination.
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

// Update refreshes NVD feeds and atomically replaces the merged dataset.
func (u *Updater) Update(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Dir == "" {
		return errors.New("NVD data directory is empty")
	}
	if strings.TrimSpace(u.Source) == "" {
		u.Source = DefaultNVDSource
	}
	if u.Client == nil {
		u.Client = newNVDHTTPClient()
	}
	if u.Now == nil {
		u.Now = func() time.Time { return time.Now().UTC() }
	}
	now := u.Now().UTC().Truncate(time.Second)
	if err := u.validateSource(); err != nil {
		return u.finishFailure(err)
	}
	if err := os.MkdirAll(filepath.Join(u.Dir, "feeds"), 0o750); err != nil {
		return u.finishFailure(err)
	}
	dataPath := filepath.Join(u.Dir, "nvd.json")
	markerPath := filepath.Join(u.Dir, ".last_updated")
	oldData, readErr := os.ReadFile(dataPath)
	hadData := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return u.finishFailure(fmt.Errorf("read existing NVD data: %w", readErr))
	}
	previous, err := readRecords(dataPath)
	if err != nil {
		previous = make(map[string]json.RawMessage)
	}
	last, _ := readMarker(markerPath)
	fullLoad := !hadData || len(previous) == 0
	fullRefresh := fullLoad || last.IsZero() || now.Sub(last) > 7*24*time.Hour
	warnings := 0
	firstSkipped := ""
	changedYears := false
	if fullLoad {
		previous = make(map[string]json.RawMessage)
		for year := 2002; year <= now.Year(); year++ {
			feedRecords, skipped, first, feedErr := u.loadFeed(ctx, fmt.Sprint(year))
			warnings += skipped
			if firstSkipped == "" {
				firstSkipped = first
			}
			if feedErr != nil {
				return u.finishFailure(feedErr)
			}
			mergeRecords(previous, feedRecords)
		}
		modified, skipped, first, feedErr := u.loadFeed(ctx, "modified")
		warnings += skipped
		if firstSkipped == "" {
			firstSkipped = first
		}
		if feedErr != nil {
			return u.finishFailure(feedErr)
		}
		mergeRecords(previous, modified)
	} else {
		if fullRefresh {
			for year := 2002; year <= now.Year(); year++ {
				changed, feedRecords, skipped, first, feedErr := u.refreshFeed(ctx, fmt.Sprint(year))
				warnings += skipped
				if firstSkipped == "" {
					firstSkipped = first
				}
				if feedErr != nil {
					return u.finishFailure(feedErr)
				}
				if changed {
					changedYears = true
				}
				_ = feedRecords
			}
		}
		if changedYears {
			previous = make(map[string]json.RawMessage)
			for year := 2002; year <= now.Year(); year++ {
				feedRecords, skipped, first, feedErr := readFeedFile(filepath.Join(u.Dir, "feeds", feedFilename(fmt.Sprint(year))))
				warnings += skipped
				if firstSkipped == "" {
					firstSkipped = first
				}
				if feedErr != nil {
					return u.finishFailure(feedErr)
				}
				mergeRecords(previous, feedRecords)
			}
		}
		modifiedChanged, modified, skipped, first, feedErr := u.refreshFeed(ctx, "modified")
		warnings += skipped
		if firstSkipped == "" {
			firstSkipped = first
		}
		if feedErr != nil {
			return u.finishFailure(feedErr)
		}
		if modifiedChanged {
			mergeRecords(previous, modified)
		}
	}
	if warnings > 0 && u.Warnf != nil {
		u.Warnf("skipped %d NVD CVE records with invalid timestamps; first CVE id %s", warnings, firstSkipped)
	}
	if len(previous) == 0 {
		return u.finishFailure(errors.New("NVD feed merge contains no valid CVE records"))
	}
	data, err := encodeRecords(previous)
	if err != nil {
		return u.finishFailure(err)
	}
	if err := atomicWrite(dataPath, data, 0o640); err != nil {
		return u.finishFailure(err)
	}
	if err := atomicWrite(markerPath, []byte(now.Format(time.RFC3339)+"\n"), 0o640); err != nil {
		if hadData {
			err = errors.Join(err, atomicWrite(dataPath, oldData, 0o640))
		} else {
			err = errors.Join(err, os.Remove(dataPath))
		}
		return u.finishFailure(err)
	}
	ids := sortedIDs(previous)
	u.stateMu.Lock()
	u.records, u.ids, u.updatedAt, u.loaded, u.lastFailure = previous, ids, now, true, 0
	u.stateMu.Unlock()
	return nil
}

func (u *Updater) finishFailure(err error) error {
	class := failureTransient
	var feedErr *feedError
	if errors.As(err, &feedErr) {
		class = feedErr.class
	}
	u.stateMu.Lock()
	u.lastFailure = class
	u.stateMu.Unlock()
	return err
}

func (u *Updater) validateSource() error {
	parsed, err := url.Parse(u.Source)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return &feedError{class: failureConfiguration, err: errors.New("NVD feed base must be an HTTPS URL without userinfo, query, or fragment")}
	}
	return nil
}

func (u *Updater) refreshFeed(ctx context.Context, name string) (bool, map[string]json.RawMessage, int, string, error) {
	metadata, rawMeta, err := u.fetchMetadata(ctx, name)
	if err != nil {
		return false, nil, 0, "", err
	}
	feedPath := filepath.Join(u.Dir, "feeds", feedFilename(name))
	metaPath := filepath.Join(u.Dir, "feeds", feedMetaFilename(name))
	storedMeta, metaErr := os.ReadFile(metaPath)
	if metaErr == nil && metadataSHA(storedMeta) == metadata.SHA256 {
		if records, skipped, first, readErr := readFeedFile(feedPath); readErr == nil {
			return false, records, skipped, first, nil
		}
	}
	data, err := u.fetchGzipFeed(ctx, name)
	if err != nil {
		return false, nil, 0, "", err
	}
	digest := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), metadata.SHA256) {
		return false, nil, 0, "", &feedError{class: failureTransient, err: fmt.Errorf("NVD feed %s checksum mismatch", name)}
	}
	records, skipped, first, err := parseFeed(data)
	if err != nil {
		return false, nil, skipped, first, err
	}
	if len(records) == 0 {
		return false, nil, skipped, first, &feedError{class: failureTransient, err: fmt.Errorf("NVD feed %s contains no valid CVE records", name)}
	}
	if err := atomicWrite(feedPath, data, 0o640); err != nil {
		return false, nil, skipped, first, err
	}
	if err := atomicWrite(metaPath, rawMeta, 0o640); err != nil {
		return false, nil, skipped, first, err
	}
	return true, records, skipped, first, nil
}

func (u *Updater) loadFeed(ctx context.Context, name string) (map[string]json.RawMessage, int, string, error) {
	_, records, skipped, first, err := u.refreshFeed(ctx, name)
	return records, skipped, first, err
}

func (u *Updater) fetchMetadata(ctx context.Context, name string) (feedMetadata, []byte, error) {
	url, err := u.feedURL(name, true)
	if err != nil {
		return feedMetadata{}, nil, err
	}
	data, err := u.get(ctx, url, maxMetaBytes)
	if err != nil {
		return feedMetadata{}, nil, err
	}
	digest := metadataSHA(data)
	if len(digest) != 64 {
		return feedMetadata{}, nil, &feedError{class: failureTransient, err: fmt.Errorf("NVD feed %s metadata has no valid sha256", name)}
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return feedMetadata{}, nil, &feedError{class: failureTransient, err: fmt.Errorf("NVD feed %s metadata has invalid sha256", name)}
	}
	return feedMetadata{SHA256: digest}, data, nil
}

func metadataSHA(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.TrimSpace(key) == "sha256" {
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return ""
}

func (u *Updater) fetchGzipFeed(ctx context.Context, name string) ([]byte, error) {
	url, err := u.feedURL(name, false)
	if err != nil {
		return nil, err
	}
	compressed, err := u.get(ctx, url, maxFeedBytes)
	if err != nil {
		return nil, err
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, &feedError{class: failureTransient, err: fmt.Errorf("open NVD feed %s gzip: %w", name, err)}
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxFeedBytes+1))
	if err != nil || len(data) > maxFeedBytes {
		return nil, &feedError{class: failureTransient, err: fmt.Errorf("read NVD feed %s: %w", name, err)}
	}
	return data, nil
}

func (u *Updater) feedURL(name string, metadata bool) (string, error) {
	if name != "modified" {
		for _, r := range name {
			if r < '0' || r > '9' {
				return "", errors.New("invalid NVD feed name")
			}
		}
		if len(name) != 4 {
			return "", errors.New("invalid NVD feed name")
		}
	}
	base, err := url.Parse(strings.TrimRight(u.Source, "/"))
	if err != nil {
		return "", err
	}
	filename := "nvdcve-2.0-" + name + ".json.gz"
	if metadata {
		filename = "nvdcve-2.0-" + name + ".meta"
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/" + filename
	return base.String(), nil
}

func (u *Updater) get(ctx context.Context, target string, maxBytes int64) ([]byte, error) {
	client := *u.Client
	client.Timeout = 5 * time.Minute
	var body []byte
	policy := u.retryPolicy()
	err := retry.DoHTTPRead(ctx, &client, policy, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	}, func(response *http.Response) error {
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
			return &feedError{class: failureGone, err: fmt.Errorf("NVD feed returned HTTP %d", response.StatusCode)}
		}
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusMethodNotAllowed {
			return &feedError{class: failureConfiguration, err: fmt.Errorf("NVD feed returned HTTP %d", response.StatusCode)}
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			statusErr := retry.HTTPError(response)
			if response.StatusCode >= 500 || response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusRequestTimeout {
				return retryableError{err: statusErr}
			}
			return &feedError{class: failureTransient, err: fmt.Errorf("NVD feed returned HTTP %d", response.StatusCode)}
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
		if readErr != nil {
			return retryableError{err: readErr}
		}
		if int64(len(body)) > maxBytes {
			return &feedError{class: failureTransient, err: errors.New("NVD feed response exceeds the size limit")}
		}
		if response.ContentLength >= 0 && int64(len(body)) < response.ContentLength {
			return retryableError{err: io.ErrUnexpectedEOF}
		}
		return nil
	})
	if err != nil {
		var feedErr *feedError
		if errors.As(err, &feedErr) {
			return nil, feedErr
		}
		return nil, &feedError{class: failureTransient, err: err}
	}
	return body, nil
}

func (u *Updater) HealthStatus(now time.Time) string {
	u.stateMu.RLock()
	defer u.stateMu.RUnlock()
	if u.lastFailure == failureGone || u.lastFailure == failureConfiguration {
		return "error"
	}
	if !u.loaded || len(u.records) == 0 {
		return "error"
	}
	if u.lastFailure != 0 || u.updatedAt.IsZero() || now.UTC().Sub(u.updatedAt) > 72*time.Hour || u.updatedAt.After(now.UTC()) {
		return "degraded"
	}
	return "ok"
}

func parseFeed(data []byte) (map[string]json.RawMessage, int, string, error) {
	var feed nvdFeed
	if err := json.Unmarshal(data, &feed); err != nil {
		return nil, 0, "", &feedError{class: failureTransient, err: fmt.Errorf("parse NVD feed: %w", err)}
	}
	if len(feed.Vulnerabilities) == 0 {
		return nil, 0, "", &feedError{class: failureTransient, err: errors.New("NVD feed has no vulnerability records")}
	}
	records := make(map[string]json.RawMessage, len(feed.Vulnerabilities))
	skipped := 0
	first := ""
	for _, item := range feed.Vulnerabilities {
		var record nvdRecord
		if len(item.CVE) == 0 || json.Unmarshal(item.CVE, &record) != nil || record.ID == "" || !validNVDTimestamp(record.Published) || !validNVDTimestamp(record.LastChange) {
			skipped++
			if first == "" && record.ID != "" {
				first = record.ID
			}
			continue
		}
		records[record.ID] = append(json.RawMessage(nil), item.CVE...)
	}
	if len(records) == 0 {
		return nil, skipped, first, &feedError{class: failureTransient, err: errors.New("non-empty NVD feed has no valid CVE records")}
	}
	return records, skipped, first, nil
}

func readFeedFile(path string) (map[string]json.RawMessage, int, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, "", err
	}
	return parseFeed(data)
}

func validNVDTimestamp(value string) bool {
	if value == "" {
		return false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05"} {
		if _, err := time.Parse(layout, value); err == nil {
			return true
		}
	}
	_, err := time.ParseInLocation("2006-01-02T15:04:05.000", value, time.UTC)
	return err == nil
}

func mergeRecords(target, source map[string]json.RawMessage) {
	for id, record := range source {
		target[id] = append(json.RawMessage(nil), record...)
	}
}

func encodeRecords(records map[string]json.RawMessage) ([]byte, error) {
	ids := sortedIDs(records)
	output := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		output = append(output, records[id])
	}
	data, err := json.Marshal(output)
	if err != nil || !json.Valid(data) || len(data) == 0 {
		return nil, fmt.Errorf("validate merged NVD data: %w", err)
	}
	return data, nil
}

func feedFilename(name string) string     { return "nvdcve-2.0-" + name + ".json" }
func feedMetaFilename(name string) string { return "nvdcve-2.0-" + name + ".meta" }

func sortedIDs(records map[string]json.RawMessage) []string {
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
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
		var record nvdRecord
		if err := json.Unmarshal(raw, &record); err != nil || record.ID == "" {
			return nil, errors.New("stored NVD dataset contains an invalid record")
		}
		result[record.ID] = append(json.RawMessage(nil), raw...)
	}
	return result, nil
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
	return &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil || req.URL.Fragment != "" {
			return errors.New("NVD redirect has a disallowed URL")
		}
		return nil
	}}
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

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nvd-*.tmp")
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
