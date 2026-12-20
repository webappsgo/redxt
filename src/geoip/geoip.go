// Package geoip implements AI.md PART 20: built-in GeoIP support backed
// by sapics/ip-location-db MMDB release assets.
//
// GeoIP is a risk signal only — never the sole access-control gate. A
// request from a blocked country still passes through every other layer
// of the security pipeline (rate limiting, authentication, authorization,
// input validation, audit logging), and a request from an allowed
// country skips none of them either. Country/ASN/city data is trivially
// bypassed via VPN, residential proxy, or Tor, so any blocking decision
// built on this package is advisory, not authoritative.
//
// The ASN database's autonomous_system_organization field is a BGP/RIR
// derived AS holder name, not an RDAP/WHOIS registrant record — it must
// never be labeled "WHOIS" in code, config, or UI text.
//
// This package never falls back to MaxMind GeoLite2. GeoLite2 requires
// accepting the MaxMind GeoLite2 EULA in addition to CC BY-SA 4.0
// attribution, which is incompatible with the project's zero-config,
// no-account-required first run.
package geoip

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/urlvars"
)

// AttributionHTML is the verbatim DB-IP attribution notice AI.md PART 20
// requires on every page that displays GeoIP-derived data.
const AttributionHTML = `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`

// Logger is the narrow logging seam this package needs, satisfied by
// src/logging's logger without importing it directly.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// noopLogger discards every message. It is the zero-value Logger so a
// Service built without one never panics.
type noopLogger struct{}

func (noopLogger) Infof(string, ...any)  {}
func (noopLogger) Warnf(string, ...any)  {}
func (noopLogger) Errorf(string, ...any) {}

// ASN holds the fields the asn.mmdb category decodes, per AI.md PART 20.
type ASN struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

// Country holds the canonical nested user-country.mmdb field.
type Country struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// City holds the fields the dbip-city-ipv4/ipv6.mmdb categories decode,
// per AI.md PART 20.
type City struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Postcode    string  `maxminddb:"postcode"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Timezone    string  `maxminddb:"timezone"`
}

// Result is what Lookup returns: whichever fields the loaded databases
// resolved for the address, empty where a category is disabled, not
// loaded yet, or did not match.
type Result struct {
	CountryCode     string
	ASNNumber       uint
	ASNOrganization string
	City            string
	State1          string
	State2          string
	Postcode        string
	Latitude        float64
	Longitude       float64
	Timezone        string
}

// DatabaseStatus describes one fixed GeoIP dataset for the admin view.
type DatabaseStatus struct {
	ID           string `json:"id"`
	File         string `json:"file"`
	DatabaseType string `json:"database_type"`
	BuildEpoch   uint   `json:"build_epoch"`
	Size         int64  `json:"size"`
	LastUpdated  string `json:"last_updated"`
}

// readers bundles the three open MMDB readers a Service holds. A nil
// field means that database is not downloaded yet.
type readers struct {
	asn     *maxminddb.Reader
	country *maxminddb.Reader
	city4   *maxminddb.Reader
	city6   *maxminddb.Reader
}

// Service is a running GeoIP subsystem: it owns the current set of open
// MMDB readers, refreshes them via Refresh, and answers Lookup and
// Blocked calls concurrently with a refresh swapping readers underneath.
type Service struct {
	cfg    config.GeoIP
	cfgMu  sync.RWMutex
	dir    string
	log    Logger
	client *http.Client
	urls   downloadURLs

	mu        sync.RWMutex
	rdr       readers
	refreshMu sync.Mutex

	warnMu       sync.Mutex
	lastWarnTime time.Time
}

// SetPolicy updates the live operator policy without replacing open readers.
func (s *Service) SetPolicy(policy config.GeoIP) {
	s.cfgMu.Lock()
	s.cfg = policy
	s.cfgMu.Unlock()
}

// Policy returns the active operator policy.
func (s *Service) Policy() config.GeoIP {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// Databases reports metadata and file sizes in the stable PART 20 order.
func (s *Service) Databases() []DatabaseStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := []struct {
		id, file string
		reader   *maxminddb.Reader
	}{
		{"asn", asnFile, s.rdr.asn},
		{"country", countryFile, s.rdr.country},
		{"city_ipv4", cityIPv4File, s.rdr.city4},
		{"city_ipv6", cityIPv6File, s.rdr.city6},
	}
	result := make([]DatabaseStatus, 0, len(items))
	for _, item := range items {
		status := DatabaseStatus{ID: item.id, File: item.file}
		if item.reader != nil {
			status.DatabaseType = item.reader.Metadata.DatabaseType
			status.BuildEpoch = item.reader.Metadata.BuildEpoch
		}
		if info, err := os.Stat(filepath.Join(s.dir, item.file)); err == nil {
			status.Size = info.Size()
		}
		if marker, err := os.ReadFile(filepath.Join(s.dir, item.id+".last_updated")); err == nil {
			if updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker))); err == nil {
				status.LastUpdated = updated.UTC().Format(time.RFC3339)
			}
		}
		result = append(result, status)
	}
	return result
}

// New builds a Service from server.geoip.* policy config. The database
// directory is fixed by the caller to {data_dir}/security/geoip. A nil
// logger discards log output.
func New(cfg config.GeoIP, defaultDir string, log Logger) *Service {
	if log == nil {
		log = noopLogger{}
	}
	return &Service{
		cfg:    cfg,
		dir:    defaultDir,
		log:    log,
		client: http.DefaultClient,
		urls:   defaultDownloadURLs,
	}
}

// Dir returns the directory this Service downloads and reads MMDB files
// from.
func (s *Service) Dir() string {
	return s.dir
}

// Load opens each MMDB file already present under s.Dir(), without
// downloading anything. Missing files remain unavailable and GeoIP
// lookups continue to fail open.
func (s *Service) Load() error {
	next := readers{}
	var errs []error
	s.mu.RLock()
	previous := s.rdr
	s.mu.RUnlock()

	if r, err := openIfExists(filepath.Join(s.dir, asnFile), "asn"); err != nil {
		errs = append(errs, err)
		next.asn = previous.asn
	} else {
		next.asn = usePreviousIfMissing(r, previous.asn)
	}
	if r, err := openIfExists(filepath.Join(s.dir, countryFile), "country"); err != nil {
		errs = append(errs, err)
		next.country = previous.country
	} else {
		next.country = usePreviousIfMissing(r, previous.country)
	}
	if r, err := openIfExists(filepath.Join(s.dir, cityIPv4File), "city_ipv4"); err != nil {
		errs = append(errs, err)
		next.city4 = previous.city4
	} else {
		next.city4 = usePreviousIfMissing(r, previous.city4)
	}
	if r, err := openIfExists(filepath.Join(s.dir, cityIPv6File), "city_ipv6"); err != nil {
		errs = append(errs, err)
		next.city6 = previous.city6
	} else {
		next.city6 = usePreviousIfMissing(r, previous.city6)
	}

	s.swap(next)
	return errors.Join(errs...)
}

// openIfExists opens path with maxminddb, returning a nil reader and a
// nil error when the file does not exist yet (first run before the
// first download completes).
func openIfExists(path, id string) (*maxminddb.Reader, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return openValidated(path, id)
}

func usePreviousIfMissing(next, previous *maxminddb.Reader) *maxminddb.Reader {
	if next == nil {
		return previous
	}
	return next
}

// HealthStatus reports the public-safe state of one database using its
// own freshness marker. Enrichment datasets fail open, so unavailable or
// stale data is always degraded rather than critical.
func (s *Service) HealthStatus(id string, now time.Time) string {
	s.mu.RLock()
	loaded := false
	switch id {
	case "asn":
		loaded = s.rdr.asn != nil
	case "country":
		loaded = s.rdr.country != nil
	case "city_ipv4":
		loaded = s.rdr.city4 != nil
	case "city_ipv6":
		loaded = s.rdr.city6 != nil
	default:
		s.mu.RUnlock()
		return "degraded"
	}
	s.mu.RUnlock()
	if !loaded {
		return "degraded"
	}
	marker, err := os.ReadFile(filepath.Join(s.dir, id+".last_updated"))
	if err != nil {
		return "degraded"
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil || updated.After(now.Add(5*time.Minute)) || now.Sub(updated) > 21*24*time.Hour {
		return "degraded"
	}
	return "ok"
}

// NeedsRefresh is true when at least one enabled-by-spec database is
// missing, unavailable, or stale. It is used for the non-blocking first-run
// update; normal refreshes remain on the configured scheduler cadence.
func (s *Service) NeedsRefresh(now time.Time) bool {
	for _, id := range []string{"asn", "country", "city_ipv4", "city_ipv6"} {
		if s.HealthStatus(id, now) != "ok" {
			return true
		}
	}
	return false
}

// swap installs next as the current reader set, closing whatever
// readers it replaces.
func (s *Service) swap(next readers) {
	s.mu.Lock()
	old := s.rdr
	s.rdr = next
	s.mu.Unlock()

	if old.asn != next.asn {
		closeReader(old.asn)
	}
	if old.country != next.country {
		closeReader(old.country)
	}
	if old.city4 != next.city4 {
		closeReader(old.city4)
	}
	if old.city6 != next.city6 {
		closeReader(old.city6)
	}
}

// closeReader closes r if it is non-nil, discarding the error since a
// close failure on a reader being replaced or shut down is not
// actionable.
func closeReader(r *maxminddb.Reader) {
	if r != nil {
		_ = r.Close()
	}
}

// Close releases every open MMDB reader. The Service must not be used
// after Close.
func (s *Service) Close() error {
	s.swap(readers{})
	return nil
}

// Lookup resolves ip against the loaded databases. Per AI.md PART 20,
// RFC 1918, RFC 4193, loopback, link-local, and unspecified addresses
// are never looked up and Lookup returns an empty Result immediately.
func (s *Service) Lookup(ip net.IP) Result {
	if !urlvars.IsPublicIP(ip) {
		return Result{}
	}

	s.mu.RLock()
	rdr := s.rdr
	s.mu.RUnlock()

	var res Result
	unavailable := rdr.asn == nil && rdr.country == nil && rdr.city4 == nil && rdr.city6 == nil

	if rdr.asn != nil {
		var rec ASN
		if err := rdr.asn.Lookup(ip, &rec); err == nil {
			res.ASNNumber = rec.Number
			res.ASNOrganization = rec.Organization
		} else {
			unavailable = true
		}
	}

	if rdr.country != nil {
		var rec Country
		if err := rdr.country.Lookup(ip, &rec); err == nil {
			res.CountryCode = rec.Country.ISOCode
		} else {
			unavailable = true
		}
	}

	cityReader := rdr.city4
	if ip.To4() == nil {
		cityReader = rdr.city6
	}
	if cityReader != nil {
		var rec City
		if err := cityReader.Lookup(ip, &rec); err == nil {
			res.City = rec.City
			res.State1 = rec.State1
			res.State2 = rec.State2
			res.Postcode = rec.Postcode
			res.Latitude = rec.Latitude
			res.Longitude = rec.Longitude
			res.Timezone = rec.Timezone
			if res.CountryCode == "" {
				res.CountryCode = rec.CountryCode
			}
		} else {
			unavailable = true
		}
	}
	if unavailable {
		s.warnUnavailable(time.Now())
	}

	return res
}

// LookupCountry returns the country code and whether a fresh country
// database completed this request's lookup. An empty code with true means
// the address is UNKNOWN; false means GeoIP must fail open for this request.
func (s *Service) LookupCountry(ip net.IP) (string, bool) {
	if s.HealthStatus("country", time.Now().UTC()) != "ok" {
		return "", false
	}
	if !urlvars.IsPublicIP(ip) {
		return "", true
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.rdr.country == nil {
		return "", false
	}
	var record Country
	if err := s.rdr.country.Lookup(ip, &record); err != nil {
		return "", false
	}
	return record.Country.ISOCode, true
}

func (s *Service) warnUnavailable(now time.Time) {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	if !s.lastWarnTime.IsZero() && now.Sub(s.lastWarnTime) < time.Minute {
		return
	}
	s.lastWarnTime = now
	s.log.Warnf("geoip_unavailable: lookup data unavailable; continuing without GeoIP")
}

// Blocked implements the AI.md PART 20 country-blocking precedence
// table:
//
//	both lists empty          -> never blocked
//	allow_countries non-empty -> blocked unless the country is listed (wins over deny)
//	deny_countries non-empty  -> blocked when the country is listed
//
// Private/internal addresses are never blocked (Lookup already returns
// an empty Result for them). A missing or disabled Country database, or
// any lookup error, fails open: not blocked, with a warning logged once
// rather than per request.
func (s *Service) Blocked(ip net.IP) bool {
	policy := s.Policy()
	if len(policy.DenyCountries) == 0 && len(policy.AllowCountries) == 0 {
		return false
	}
	if !urlvars.IsPublicIP(ip) {
		return false
	}
	s.mu.RLock()
	rdr := s.rdr.country
	s.mu.RUnlock()

	if rdr == nil {
		s.warnUnavailable(time.Now())
		return false
	}

	var rec Country
	if err := rdr.Lookup(ip, &rec); err != nil {
		s.warnUnavailable(time.Now())
		return false
	}
	if rec.Country.ISOCode == "" {
		return false
	}

	return countryBlocked(policy, rec.Country.ISOCode)
}

// countryBlocked applies the AI.md PART 20 precedence table to an
// already-resolved country code: allow_countries wins when both lists
// are set, otherwise deny_countries blocks what it lists and everything
// is allowed when both lists are empty.
func countryBlocked(cfg config.GeoIP, countryCode string) bool {
	if len(cfg.AllowCountries) > 0 {
		return !containsFold(cfg.AllowCountries, countryCode)
	}
	if len(cfg.DenyCountries) > 0 {
		return containsFold(cfg.DenyCountries, countryCode)
	}
	return false
}

// containsFold reports whether code appears in list, comparing
// case-insensitively since config authors may not always type the
// ISO 3166-1 alpha-2 code in uppercase.
func containsFold(list []string, code string) bool {
	for _, c := range list {
		if strings.EqualFold(c, code) {
			return true
		}
	}
	return false
}
