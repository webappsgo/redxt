package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/oschwald/maxminddb-golang"
	"github.com/webappsgo/redxt/src/retry"
)

// Filenames the databases are written to under Service.Dir(), matching
// the upstream ip-location-db package filenames verbatim so operators
// inspecting the directory can cross-reference AI.md PART 20's table.
const (
	asnFile      = "origin-asn.mmdb"
	countryFile  = "user-country.mmdb"
	cityIPv4File = "dbip-city-ipv4.mmdb"
	cityIPv6File = "dbip-city-ipv6.mmdb"
)

// downloadURLs holds the release URL for each database in the AI.md
// PART 20 source table.
type downloadURLs struct {
	ASN      string
	Country  string
	CityIPv4 string
	CityIPv6 string
}

// defaultDownloadURLs are the exact release URLs AI.md PART 20 specifies.
var defaultDownloadURLs = downloadURLs{
	ASN:      "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
	Country:  "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb",
	CityIPv4: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb",
	CityIPv6: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb",
}

// downloadTarget pairs a source URL with the filename it lands on under
// Service.Dir().
type downloadTarget struct {
	url  string
	file string
	id   string
}

// targets returns the four required databases in canonical order.
func (s *Service) targets() []downloadTarget {
	return []downloadTarget{
		{url: s.urls.ASN, file: asnFile, id: "asn"},
		{url: s.urls.Country, file: countryFile, id: "country"},
		{url: s.urls.CityIPv4, file: cityIPv4File, id: "city_ipv4"},
		{url: s.urls.CityIPv6, file: cityIPv6File, id: "city_ipv6"},
	}
}

// Refresh downloads each MMDB file independently and hot-swaps the
// reader set after the attempts. It is the entry
// point AI.md PART 19's scheduler calls for the geoip_update task; this
// package does not register that task itself.
//
// Each file is downloaded to a temporary file in the same directory,
// then atomically renamed into place, so a failed or partial download
// never replaces that database already serving traffic. Other database
// downloads continue if one source fails.
//
// The post-download reload is best-effort and preserves the current
// readers when any installed file cannot be opened.
func (s *Service) Refresh(ctx context.Context) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	targets := s.targets()

	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return fmt.Errorf("geoip: create %s: %w", s.dir, err)
	}

	var failures []error
	for _, t := range targets {
		if err := s.downloadOne(ctx, t); err != nil {
			failures = append(failures, err)
		}
	}

	if err := s.Load(); err != nil {
		failures = append(failures, fmt.Errorf("geoip: reload updated databases: %w", err))
	}
	if len(failures) == 0 {
		s.log.Infof("geoip: refreshed %d database file(s)", len(targets))
	} else {
		s.log.Warnf("geoip: one or more database updates failed")
	}
	return errors.Join(failures...)
}

// downloadOne fetches t.url into a temp file beside t.file's final
// destination, then renames it into place atomically.
func (s *Service) downloadOne(ctx context.Context, t downloadTarget) error {
	dest := filepath.Join(s.dir, t.file)

	var tmpPath string
	err := retry.DoHTTPRead(ctx, s.client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, t.url, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("geoip: fetch %s: unexpected status %s", t.url, resp.Status)
		}
		tmp, createErr := os.CreateTemp(s.dir, t.file+".download-*")
		if createErr != nil {
			return fmt.Errorf("geoip: create temp file for %s: %w", t.file, createErr)
		}
		attemptPath := tmp.Name()
		_, copyErr := io.Copy(tmp, resp.Body)
		closeErr := tmp.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(attemptPath)
			return fmt.Errorf("geoip: write %s: %w", t.file, errors.Join(copyErr, closeErr))
		}
		tmpPath = attemptPath
		return nil
	})
	if err != nil {
		return fmt.Errorf("geoip: fetch %s: %w", t.url, err)
	}
	defer func() { _ = os.Remove(tmpPath) }()
	validated, err := openValidated(tmpPath, t.id)
	if err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("geoip: validate %s database: %w", t.id, err)
	}
	_ = validated.Close()

	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("geoip: install %s: %w", t.file, err)
	}
	if err := s.writeFreshnessMarker(t.id, time.Now().UTC()); err != nil {
		return fmt.Errorf("geoip: update freshness marker for %s: %w", t.id, err)
	}

	return nil
}

func openValidated(path, id string) (*maxminddb.Reader, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() == 0 {
		return nil, fmt.Errorf("database is empty")
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	valid := false
	switch id {
	case "asn":
		valid = r.Metadata.DatabaseType == "ASN (compat=GeoLite2-ASN)"
	case "country":
		valid = r.Metadata.DatabaseType == "Country (compat=GeoLite2-Country)"
	case "city_ipv4":
		valid = r.Metadata.DatabaseType == "city ipv4"
	case "city_ipv6":
		valid = r.Metadata.DatabaseType == "city ipv6"
	default:
		_ = r.Close()
		return nil, fmt.Errorf("unknown database ID")
	}
	m := r.Metadata
	buildTime := time.Unix(int64(m.BuildEpoch), 0)
	if !valid || m.BuildEpoch == 0 || buildTime.After(time.Now().Add(24*time.Hour)) || m.NodeCount == 0 || m.NodeCount >= 1<<32 || (m.RecordSize != 24 && m.RecordSize != 28 && m.RecordSize != 32) {
		_ = r.Close()
		return nil, fmt.Errorf("database metadata is invalid")
	}
	address := net.ParseIP("8.8.8.8")
	if id == "city_ipv6" {
		address = net.ParseIP("2001:4860:4860::8888")
	}
	var record map[string]any
	if err := r.Lookup(address, &record); err != nil || len(record) == 0 {
		_ = r.Close()
		return nil, fmt.Errorf("known public address lookup failed")
	}
	return r, nil
}

func (s *Service) writeFreshnessMarker(id string, updated time.Time) error {
	marker := filepath.Join(s.dir, id+".last_updated")
	tmp, err := os.CreateTemp(s.dir, id+".last_updated-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := fmt.Fprintln(tmp, updated.UTC().Format(time.RFC3339)); err != nil {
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
	return os.Rename(tmpName, marker)
}
