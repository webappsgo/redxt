package blocklist

import (
	"compress/gzip"
	"context"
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
	"sync/atomic"
	"time"
)

const (
	BuiltinID              = "firehol_level1"
	BuiltinURL             = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	MaxTransferredBytes    = 64 << 20
	MaxExpandedBytes       = 256 << 20
	SourceMaxAge           = 72 * time.Hour
	MinimumUpdateInterval  = time.Hour
	blocklistDirectoryName = "security/blocklists"
	blockedWindowSeconds   = 24 * 60 * 60
)

// Source identifies one independently stored blocklist feed.
type Source struct {
	ID      string
	Type    string
	URL     string
	Format  string
	Enabled bool
}

// RedactedURL preserves URL structure and query parameter names while
// replacing every credential value before the URL is written to logs.
func (s Source) RedactedURL() string {
	parsed, err := url.Parse(s.URL)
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

// BuiltinSource returns the fixed FireHOL feed. Its identity and URL are
// constants and must not be accepted from operator configuration.
func BuiltinSource() Source {
	return Source{ID: BuiltinID, Type: TypeIP, URL: BuiltinURL, Format: FormatPlain, Enabled: true}
}

// SourceStatus is safe for internal health and admin summaries. LastError is
// a stable category, never the source URL, response body, or filesystem path.
type SourceStatus struct {
	ID         string
	Loaded     bool
	Stale      bool
	EntryCount int
	Skipped    int
	LastUpdate time.Time
	LastError  string
}

// Snapshot is immutable after publication and safe for concurrent matching.
type Snapshot struct {
	matchers map[string]*Matcher
	statuses map[string]SourceStatus
}

// Matcher combines every currently loaded source. Disabled and not-yet-loaded
// feeds contribute no rules, which preserves the documented fail-open policy.
func (s *Snapshot) MatchIP(value string) bool {
	if s == nil {
		return false
	}
	for _, matcher := range s.matchers {
		if matcher.MatchIP(value) {
			return true
		}
	}
	return false
}

// MatchIPDetails returns the matching source IDs and most specific prefix.
func (s *Snapshot) MatchIPDetails(value string) ([]string, string) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || s == nil {
		return nil, ""
	}
	var sources []string
	var best netip.Prefix
	for id, matcher := range s.matchers {
		prefix, ok := matcher.MatchIPPrefix(address)
		if !ok {
			continue
		}
		sources = append(sources, id)
		if !best.IsValid() || prefix.Bits() > best.Bits() {
			best = prefix
		}
	}
	sort.Strings(sources)
	if !best.IsValid() {
		return sources, ""
	}
	return sources, best.String()
}

// MatchDomain applies the combined loaded domain rules.
func (s *Snapshot) MatchDomain(value string) bool {
	if s == nil {
		return false
	}
	for _, matcher := range s.matchers {
		if matcher.MatchDomain(value) {
			return true
		}
	}
	return false
}

// Status returns source summaries in stable identifier order.
func (s *Snapshot) Status() []SourceStatus {
	if s == nil {
		return nil
	}
	ids := make([]string, 0, len(s.statuses))
	for id := range s.statuses {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]SourceStatus, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.statuses[id])
	}
	return out
}

// Manager owns source files and atomically publishes the combined matcher.
type Manager struct {
	directory      string
	client         *http.Client
	validateHosts  bool
	trustedRanges  []netip.Prefix
	now            func() time.Time
	mu             sync.Mutex
	lastAttempt    map[string]time.Time
	knownSources   map[string]Source
	current        atomic.Pointer[Snapshot]
	blockedMu      sync.Mutex
	blocked        [blockedWindowSeconds + 1]blockedCounter
	goneWarnMu     sync.Mutex
	goneWarned     map[string]string
	warnSourceGone func(Source, int)
}

type sourceGoneError struct {
	status int
}

func (e sourceGoneError) Error() string { return fmt.Sprintf("blocklist returned HTTP %d", e.status) }

type blockedCounter struct {
	second int64
	count  uint64
}

// RecordBlocked adds one rejected request to the bounded rolling counter.
func (m *Manager) RecordBlocked() {
	if m == nil {
		return
	}
	second := m.now().UTC().Unix()
	m.blockedMu.Lock()
	defer m.blockedMu.Unlock()
	bucket := &m.blocked[second%int64(len(m.blocked))]
	if bucket.second != second {
		bucket.second = second
		bucket.count = 0
	}
	bucket.count++
}

// BlockedToday returns the number of requests rejected in the preceding 24 hours.
func (m *Manager) BlockedToday() uint64 {
	if m == nil {
		return 0
	}
	now := m.now().UTC().Unix()
	cutoff := now - blockedWindowSeconds
	var total uint64
	m.blockedMu.Lock()
	defer m.blockedMu.Unlock()
	for _, bucket := range m.blocked {
		if bucket.second >= cutoff && bucket.second <= now {
			total += bucket.count
		}
	}
	return total
}

// NewManager creates a manager whose files live below dataDir/security/blocklists.
func NewManager(dataDir string, client *http.Client, trustedRanges []netip.Prefix) (*Manager, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("blocklist data directory is required")
	}
	validateHosts := client == nil
	if client == nil {
		client = publicHTTPClient()
	}
	directory := filepath.Join(dataDir, filepath.FromSlash(blocklistDirectoryName))
	return &Manager{
		directory:     directory,
		client:        client,
		validateHosts: validateHosts,
		trustedRanges: append([]netip.Prefix(nil), trustedRanges...),
		now:           func() time.Time { return time.Now().UTC() },
		lastAttempt:   make(map[string]time.Time),
		knownSources:  make(map[string]Source),
		goneWarned:    make(map[string]string),
	}, nil
}

// SetSourceGoneWarning installs the logger callback for permanent source failures.
func (m *Manager) SetSourceGoneWarning(warn func(Source, int)) {
	if m != nil {
		m.warnSourceGone = warn
	}
}

// Current returns the current immutable matching snapshot.
func (m *Manager) Current() *Snapshot {
	if m == nil {
		return nil
	}
	return m.current.Load()
}

// SourceFileSize reports the stored byte size for one validated source ID.
func (m *Manager) SourceFileSize(id string) int64 {
	if m == nil || !validSourceID(id) {
		return 0
	}
	info, err := os.Lstat(m.sourcePath(id))
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0
	}
	return info.Size()
}

// Load reads every enabled source's last-good file and publishes the usable
// subset. A bad or stale source never prevents other sources from loading.
func (m *Manager) Load(sources []Source) *Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	matchers := make(map[string]*Matcher)
	statuses := make(map[string]SourceStatus)
	now := m.now().UTC()
	m.loadRetiredSources(matchers, statuses, now)
	for _, source := range sources {
		if !validSourceID(source.ID) {
			continue
		}
		m.knownSources[source.ID] = source
		_ = os.Remove(m.retiredPath(source.ID))
		if !source.Enabled || !validSourceID(source.ID) {
			continue
		}
		status := SourceStatus{ID: source.ID, Stale: true, LastError: "missing"}
		path := m.sourcePath(source.ID)
		info, statErr := os.Lstat(path)
		if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			status.LastError = "unavailable"
			statuses[source.ID] = status
			continue
		}
		file, err := os.Open(path)
		if err == nil {
			parsed, parseErr := Parse(file, m.parseOptions(source))
			closeErr := file.Close()
			if parseErr == nil {
				parseErr = closeErr
			}
			if parseErr == nil {
				status.Loaded = true
				status.EntryCount = len(parsed.Entries)
				status.Skipped = parsed.Skipped
				status.LastError = ""
				matchers[source.ID] = NewMatcher(parsed.Entries)
			} else {
				status.LastError = "invalid"
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			status.LastError = "unavailable"
		}
		if marker, err := os.ReadFile(m.markerPath(source.ID)); err == nil {
			if updated, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(marker))); parseErr == nil {
				status.LastUpdate = updated.UTC()
				status.Stale = !status.Loaded || now.Sub(status.LastUpdate) > SourceMaxAge || status.LastUpdate.After(now.Add(time.Minute))
				if status.Loaded && status.Stale {
					status.LastError = "stale"
				}
			} else if status.Loaded {
				status.LastError = "stale"
			}
		} else if status.Loaded {
			status.LastError = "stale"
		}
		statuses[source.ID] = status
	}
	return m.publish(matchers, statuses)
}

// RetireSource keeps a removed source's last-good rules active for this
// process while excluding it from configuration and future scheduled updates.
func (m *Manager) RetireSource(id string) error {
	if m == nil || !validSourceID(id) || id == BuiltinID {
		return errors.New("invalid or reserved blocklist source id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.current.Load()
	if current == nil {
		return nil
	}
	if _, loaded := current.matchers[id]; !loaded {
		return nil
	}
	source, known := m.knownSources[id]
	if !known {
		return errors.New("blocklist source metadata is unavailable")
	}
	if err := m.writeRetiredSource(source); err != nil {
		return err
	}
	return nil
}

// Clear disables all currently enforced sources without deleting last-good files.
func (m *Manager) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.publish(make(map[string]*Matcher), make(map[string]SourceStatus))
	m.mu.Unlock()
}

// Update downloads, validates, and atomically installs one source. A failed
// update leaves any previously published matcher and source file in use.
func (m *Manager) Update(ctx context.Context, source Source, force bool) (SourceStatus, error) {
	if m == nil {
		return SourceStatus{}, errors.New("blocklist manager is nil")
	}
	if !source.Enabled {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.removeSource(source.ID)
		return SourceStatus{ID: source.ID}, nil
	}
	if err := m.ValidateSource(ctx, source); err != nil {
		return SourceStatus{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	if last := m.lastAttempt[source.ID]; !force && !last.IsZero() && now.Sub(last) < MinimumUpdateInterval {
		return m.statusFor(source.ID), errors.New("update throttled")
	}
	m.lastAttempt[source.ID] = now
	if err := m.ensureDirectory(); err != nil {
		return m.failedStatus(source.ID, "unavailable"), err
	}
	parsed, err := m.downloadAndValidate(ctx, source)
	if err != nil {
		status := m.failedStatus(source.ID, classifyError(err))
		var gone sourceGoneError
		if errors.As(err, &gone) {
			m.warnGone(source, gone.status)
		}
		return status, err
	}
	updatedAt := m.now().UTC()
	status := SourceStatus{
		ID:         source.ID,
		Loaded:     true,
		EntryCount: len(parsed.Entries),
		Skipped:    parsed.Skipped,
		LastUpdate: updatedAt,
	}
	if err := m.install(source, parsed, updatedAt); err != nil {
		return m.failedStatus(source.ID, "unavailable"), err
	}
	m.knownSources[source.ID] = source
	_ = os.Remove(m.retiredPath(source.ID))
	status.Stale = false
	m.replaceSource(source.ID, NewMatcher(parsed.Entries), status)
	return status, nil
}

// ValidateSource checks a source's syntax and, for the production manager,
// confirms its current DNS answers are safe public destinations.
func (m *Manager) ValidateSource(ctx context.Context, source Source) error {
	if m == nil {
		return errors.New("blocklist manager is nil")
	}
	if !validSourceID(source.ID) || source.ID == BuiltinID && source != BuiltinSource() {
		return errors.New("invalid or reserved blocklist source id")
	}
	if err := validateSource(source); err != nil {
		return err
	}
	if m.validateHosts {
		parsed, _ := url.Parse(source.URL)
		return validatePublicDestination(ctx, parsed.Hostname())
	}
	return nil
}

// ValidateStoredSource reparses an installed feed using changed type or format
// settings before the configuration is allowed to adopt them.
func (m *Manager) ValidateStoredSource(source Source) error {
	if m == nil || !validSourceID(source.ID) {
		return errors.New("invalid blocklist source id")
	}
	info, err := os.Lstat(m.sourcePath(source.ID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("stored blocklist source is unavailable")
	}
	file, err := os.Open(m.sourcePath(source.ID))
	if err != nil {
		return errors.New("stored blocklist source is unavailable")
	}
	_, parseErr := Parse(file, m.parseOptions(source))
	closeErr := file.Close()
	if parseErr != nil {
		return parseErr
	}
	return closeErr
}

func (m *Manager) downloadAndValidate(ctx context.Context, source Source) (ParseResult, error) {
	parsedURL, err := url.Parse(source.URL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" || parsedURL.User != nil || parsedURL.Fragment != "" {
		return ParseResult{}, errors.New("blocklist source URL must be an HTTPS URL without userinfo")
	}
	if m.validateHosts {
		if err := validatePublicDestination(ctx, parsedURL.Hostname()); err != nil {
			return ParseResult{}, err
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return ParseResult{}, errors.New("invalid blocklist request")
	}
	request.Header.Set("Accept-Encoding", "gzip")
	client := *m.client
	previousRedirect := client.CheckRedirect
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" {
			return errors.New("blocklist redirect must remain HTTPS")
		}
		if request.URL.User != nil || request.URL.Fragment != "" {
			return errors.New("blocklist redirect contains disallowed URL components")
		}
		if m.validateHosts {
			if err := validatePublicDestination(request.Context(), request.URL.Hostname()); err != nil {
				return err
			}
		}
		if len(via) > 10 {
			return errors.New("too many blocklist redirects")
		}
		if previousRedirect != nil {
			return previousRedirect(request, via)
		}
		return nil
	}
	response, err := client.Do(request)
	if err != nil {
		return ParseResult{}, fmt.Errorf("fetch blocklist: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
			return ParseResult{}, sourceGoneError{status: response.StatusCode}
		}
		return ParseResult{}, fmt.Errorf("blocklist returned HTTP %d", response.StatusCode)
	}
	var body io.Reader = &limitedCounter{reader: response.Body, limit: MaxTransferredBytes + 1}
	counted := body.(*limitedCounter)
	switch strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip":
		gzipReader, gzipErr := gzip.NewReader(body)
		if gzipErr != nil {
			return ParseResult{}, errors.New("invalid gzip blocklist")
		}
		defer func() { _ = gzipReader.Close() }()
		body = gzipReader
	default:
		return ParseResult{}, errors.New("unsupported blocklist content encoding")
	}

	if err := m.ensureDirectory(); err != nil {
		return ParseResult{}, err
	}
	temporary, err := os.CreateTemp(m.directory, ".blocklist-download-")
	if err != nil {
		return ParseResult{}, fmt.Errorf("create blocklist temporary file: %w", err)
	}
	temporaryName := temporary.Name()
	defer func() { _ = os.Remove(temporaryName) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return ParseResult{}, fmt.Errorf("secure blocklist temporary file: %w", err)
	}
	written, err := io.Copy(temporary, io.LimitReader(body, MaxExpandedBytes+1))
	if err != nil {
		_ = temporary.Close()
		return ParseResult{}, fmt.Errorf("read blocklist: %w", err)
	}
	if counted.count > MaxTransferredBytes {
		_ = temporary.Close()
		return ParseResult{}, errors.New("blocklist transfer exceeds size limit")
	}
	if written > MaxExpandedBytes {
		_ = temporary.Close()
		return ParseResult{}, errors.New("expanded blocklist exceeds size limit")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return ParseResult{}, fmt.Errorf("sync blocklist temporary file: %w", err)
	}
	if _, err := temporary.Seek(0, io.SeekStart); err != nil {
		_ = temporary.Close()
		return ParseResult{}, fmt.Errorf("rewind blocklist temporary file: %w", err)
	}
	parsed, parseErr := Parse(temporary, m.parseOptions(source))
	closeErr := temporary.Close()
	if parseErr != nil {
		return ParseResult{}, parseErr
	}
	if closeErr != nil {
		return ParseResult{}, fmt.Errorf("close blocklist temporary file: %w", closeErr)
	}
	// Keep the validated path for install; parsing has already completed and
	// install performs its own same-directory atomic copy below.
	return parsed, nil
}

func (m *Manager) install(source Source, parsed ParseResult, updatedAt time.Time) error {
	path := m.sourcePath(source.ID)
	temporary, err := os.CreateTemp(m.directory, ".blocklist-install-")
	if err != nil {
		return fmt.Errorf("create blocklist install file: %w", err)
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	for _, entry := range parsed.Entries {
		var line string
		if entry.Prefix.IsValid() {
			line = entry.Prefix.String()
			if source.Type == TypeIP && source.Format == FormatHosts {
				line = entry.Prefix.Addr().String()
			}
		} else if entry.Wildcard {
			line = "*." + entry.Domain
		} else {
			line = entry.Domain
		}
		if _, err := io.WriteString(temporary, line+"\n"); err != nil {
			_ = temporary.Close()
			return fmt.Errorf("write blocklist install file: %w", err)
		}
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync blocklist install file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close blocklist install file: %w", err)
	}
	markerTemporary, err := prepareMarker(m.markerPath(source.ID), updatedAt)
	if err != nil {
		if markerTemporary != "" {
			_ = os.Remove(markerTemporary)
		}
		return fmt.Errorf("prepare blocklist freshness marker: %w", err)
	}
	defer func() { _ = os.Remove(markerTemporary) }()
	backup, err := backupFile(path, m.directory)
	if err != nil {
		return fmt.Errorf("preserve previous blocklist: %w", err)
	}
	if backup != "" {
		removeBackup := true
		defer func() {
			if removeBackup {
				_ = os.Remove(backup)
			}
		}()
		if err := os.Rename(name, path); err != nil {
			return fmt.Errorf("replace blocklist source: %w", err)
		}
		if err := os.Rename(markerTemporary, m.markerPath(source.ID)); err != nil {
			if rollbackErr := os.Rename(backup, path); rollbackErr != nil {
				removeBackup = false
				return fmt.Errorf("write blocklist freshness marker and restore previous source: %v; %w", err, rollbackErr)
			}
			return fmt.Errorf("write blocklist freshness marker: %w", err)
		}
	} else {
		if err := os.Rename(name, path); err != nil {
			return fmt.Errorf("replace blocklist source: %w", err)
		}
		if err := os.Rename(markerTemporary, m.markerPath(source.ID)); err != nil {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return fmt.Errorf("write blocklist freshness marker and remove unmarked source: %v; %w", err, removeErr)
			}
			return fmt.Errorf("write blocklist freshness marker: %w", err)
		}
	}
	if directory, err := os.Open(m.directory); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

func prepareMarker(path string, timestamp time.Time) (string, error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".blocklist-marker-")
	if err != nil {
		return "", err
	}
	name := temporary.Name()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return name, err
	}
	if _, err := io.WriteString(temporary, timestamp.UTC().Format(time.RFC3339)+"\n"); err != nil {
		_ = temporary.Close()
		return name, err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return name, err
	}
	if err := temporary.Close(); err != nil {
		return name, err
	}
	return name, nil
}

func backupFile(path, directory string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("blocklist source is not a regular file")
	}
	if info.Size() > MaxExpandedBytes {
		return "", errors.New("previous blocklist exceeds size limit")
	}
	source, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = source.Close() }()
	info, err = source.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("blocklist source is not a regular file")
	}
	backup, err := os.CreateTemp(directory, ".blocklist-previous-")
	if err != nil {
		return "", err
	}
	name := backup.Name()
	if err := backup.Chmod(0o600); err != nil {
		_ = backup.Close()
		_ = os.Remove(name)
		return "", err
	}
	if _, err := io.Copy(backup, source); err != nil {
		_ = backup.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := backup.Sync(); err != nil {
		_ = backup.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := backup.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (m *Manager) ensureDirectory() error {
	if err := os.MkdirAll(m.directory, 0o700); err != nil {
		return fmt.Errorf("create blocklist directory: %w", err)
	}
	info, err := os.Lstat(m.directory)
	if err != nil {
		return fmt.Errorf("inspect blocklist directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("blocklist directory is not a real directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(m.directory, 0o700); err != nil {
			return fmt.Errorf("secure blocklist directory: %w", err)
		}
	}
	return nil
}

func (m *Manager) parseOptions(source Source) ParseOptions {
	return ParseOptions{Type: source.Type, Format: source.Format, TrustedRanges: m.trustedRanges}
}

func (m *Manager) sourcePath(id string) string  { return filepath.Join(m.directory, id+".txt") }
func (m *Manager) markerPath(id string) string  { return filepath.Join(m.directory, id+".last_updated") }
func (m *Manager) retiredPath(id string) string { return filepath.Join(m.directory, id+".retired") }

func (m *Manager) writeRetiredSource(source Source) error {
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(m.directory, ".blocklist-retired-")
	if err != nil {
		return fmt.Errorf("create retired blocklist metadata: %w", err)
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := fmt.Fprintf(temporary, "%s\n%s\n", source.Type, source.Format); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, m.retiredPath(source.ID)); err != nil {
		return fmt.Errorf("persist retired blocklist metadata: %w", err)
	}
	if directory, err := os.Open(m.directory); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

func (m *Manager) loadRetiredSources(matchers map[string]*Matcher, statuses map[string]SourceStatus, now time.Time) {
	entries, err := os.ReadDir(m.directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".retired") {
			continue
		}
		id := strings.TrimSuffix(name, ".retired")
		if !validSourceID(id) || id == BuiltinID {
			continue
		}
		path := m.retiredPath(id)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 64 {
			continue
		}
		metadata, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fields := strings.Fields(string(metadata))
		if len(fields) != 2 {
			continue
		}
		format := fields[1]
		if format == "" {
			format = FormatAuto
		}
		source := Source{ID: id, Type: fields[0], Format: format, Enabled: true}
		if source.Type != TypeIP && source.Type != TypeDomain || source.Format != FormatAuto && source.Format != FormatPlain && source.Format != FormatCIDR && source.Format != FormatHosts || source.Type == TypeDomain && (source.Format == FormatCIDR || source.Format == FormatHosts) {
			continue
		}
		m.knownSources[id] = source
		status := SourceStatus{ID: id, Stale: true, LastError: "missing"}
		file, err := os.Open(m.sourcePath(id))
		if err == nil {
			parsed, parseErr := Parse(file, m.parseOptions(source))
			closeErr := file.Close()
			if parseErr == nil {
				parseErr = closeErr
			}
			if parseErr == nil {
				status.Loaded = true
				status.EntryCount = len(parsed.Entries)
				status.Skipped = parsed.Skipped
				status.LastError = ""
				matchers[id] = NewMatcher(parsed.Entries)
			} else {
				status.LastError = "invalid"
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			status.LastError = "unavailable"
		}
		if marker, err := os.ReadFile(m.markerPath(id)); err == nil {
			if updated, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(marker))); parseErr == nil {
				status.LastUpdate = updated.UTC()
				status.Stale = !status.Loaded || now.Sub(status.LastUpdate) > SourceMaxAge || status.LastUpdate.After(now.Add(time.Minute))
				if status.Loaded && status.Stale {
					status.LastError = "stale"
				}
			}
		}
		statuses[id] = status
	}
}

func (m *Manager) publish(matchers map[string]*Matcher, statuses map[string]SourceStatus) *Snapshot {
	snapshot := &Snapshot{matchers: matchers, statuses: statuses}
	m.current.Store(snapshot)
	return snapshot
}

func (m *Manager) replaceSource(id string, matcher *Matcher, status SourceStatus) {
	previous := m.current.Load()
	matchers := make(map[string]*Matcher)
	statuses := make(map[string]SourceStatus)
	if previous != nil {
		for key, value := range previous.matchers {
			matchers[key] = value
		}
		for key, value := range previous.statuses {
			statuses[key] = value
		}
	}
	matchers[id] = matcher
	statuses[id] = status
	m.publish(matchers, statuses)
}

func (m *Manager) failedStatus(id, category string) SourceStatus {
	previous := m.current.Load()
	var status SourceStatus
	if previous != nil {
		status = previous.statuses[id]
	}
	status.ID = id
	status.LastError = category
	status.Stale = true
	m.replaceStatus(id, status)
	return status
}

func (m *Manager) warnGone(source Source, status int) {
	if m.warnSourceGone == nil {
		return
	}
	day := m.now().UTC().Format("2006-01-02")
	m.goneWarnMu.Lock()
	if m.goneWarned[source.ID] == day {
		m.goneWarnMu.Unlock()
		return
	}
	m.goneWarned[source.ID] = day
	warn := m.warnSourceGone
	m.goneWarnMu.Unlock()
	warn(source, status)
}

func (m *Manager) replaceStatus(id string, status SourceStatus) {
	previous := m.current.Load()
	matchers := make(map[string]*Matcher)
	statuses := make(map[string]SourceStatus)
	if previous != nil {
		for key, value := range previous.matchers {
			matchers[key] = value
		}
		for key, value := range previous.statuses {
			statuses[key] = value
		}
	}
	statuses[id] = status
	m.publish(matchers, statuses)
}

func (m *Manager) removeSource(id string) {
	previous := m.current.Load()
	matchers := make(map[string]*Matcher)
	statuses := make(map[string]SourceStatus)
	if previous != nil {
		for key, value := range previous.matchers {
			if key != id {
				matchers[key] = value
			}
		}
		for key, value := range previous.statuses {
			if key != id {
				statuses[key] = value
			}
		}
	}
	m.publish(matchers, statuses)
}

func (m *Manager) statusFor(id string) SourceStatus {
	if current := m.current.Load(); current != nil {
		if status, ok := current.statuses[id]; ok {
			return status
		}
	}
	return SourceStatus{ID: id, Stale: true, LastError: "missing"}
}

func validateSource(source Source) error {
	if source.Type != TypeIP && source.Type != TypeDomain {
		return errors.New("blocklist type must be ip or domain")
	}
	if source.Format != "" && source.Format != FormatAuto && source.Format != FormatPlain && source.Format != FormatCIDR && source.Format != FormatHosts {
		return errors.New("unsupported blocklist format")
	}
	if source.Type == TypeDomain && (source.Format == FormatCIDR || source.Format == FormatHosts) {
		return errors.New("cidr and hosts formats require IP blocklists")
	}
	parsed, err := url.Parse(source.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("blocklist source URL must be an HTTPS URL without userinfo")
	}
	return nil
}

func publicHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if unsafeSourceAddress(ip) {
				return nil, errors.New("blocklist source resolves to a non-public address")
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
		if lastErr == nil {
			lastErr = errors.New("blocklist source hostname has no addresses")
		}
		return nil, lastErr
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Minute}
}

func validatePublicDestination(ctx context.Context, host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		if unsafeSourceAddress(ip) {
			return errors.New("blocklist source resolves to a non-public address")
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return errors.New("blocklist source hostname could not be resolved")
	}
	if len(ips) == 0 {
		return errors.New("blocklist source hostname has no addresses")
	}
	for _, ip := range ips {
		if unsafeSourceAddress(ip) {
			return errors.New("blocklist source resolves to a non-public address")
		}
	}
	return nil
}

func unsafeSourceAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return true
	}
	if address.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(address) {
		return true
	}
	return false
}

func validSourceID(value string) bool {
	if len(value) == 0 || len(value) > 64 || !isLowerAlphaNumeric(value[0]) {
		return false
	}
	for i := 1; i < len(value); i++ {
		character := value[i]
		if !isLowerAlphaNumeric(character) && character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func isLowerAlphaNumeric(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
}

func classifyError(err error) string {
	var gone sourceGoneError
	if errors.As(err, &gone) {
		return "gone"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "size limit"):
		return "too_large"
	case strings.Contains(message, "no valid entries"), strings.Contains(message, "invalid"), strings.Contains(message, "unsupported"):
		return "invalid"
	default:
		return "unavailable"
	}
}

type limitedCounter struct {
	reader io.Reader
	limit  int64
	count  int64
}

func (r *limitedCounter) Read(buffer []byte) (int, error) {
	remaining := r.limit - r.count
	if remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(buffer)) > remaining {
		buffer = buffer[:remaining]
	}
	n, err := r.reader.Read(buffer)
	r.count += int64(n)
	return n, err
}
