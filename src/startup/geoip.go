package startup

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/geoip"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/urlvars"
)

// startGeoIP brings up the AI.md PART 20 lookup service. It never fails
// startup: an absent or unreadable database leaves the service loaded
// with no readers, which makes every lookup a miss until the scheduler's
// geoip_update task installs one.
func (s *Server) startGeoIP(parent context.Context) {
	service := geoip.New(s.Config.Server.GeoIP, filepath.Join(s.Paths.Security, "geoip"), s.Log)
	if err := service.Load(); err != nil {
		s.Log.Warnf("GeoIP databases are not available yet: %v", err)
	}
	s.GeoIP = service
	for _, id := range []string{"asn", "country", "city_ipv4", "city_ipv6"} {
		databaseID := id
		key := "geoip_" + databaseID
		if err := health.Register(key, false, func() string {
			return service.HealthStatus(databaseID, time.Now().UTC())
		}); err != nil {
			s.Log.Warnf("Registering GeoIP health check %s: %v", key, err)
		}
	}
	if service.NeedsRefresh(time.Now().UTC()) {
		updateCtx, cancel := context.WithCancel(parent)
		s.geoIPUpdateCancel = cancel
		s.geoIPUpdateWG.Add(1)
		go func() {
			defer s.geoIPUpdateWG.Done()
			ctx, timeoutCancel := context.WithTimeout(updateCtx, 30*time.Minute)
			defer timeoutCancel()
			if err := service.Refresh(ctx); err != nil {
				s.Log.Warnf("Initial GeoIP database update did not complete: %v", err)
			}
			s.refreshHealthSnapshot(ctx)
		}()
	}
}

// refreshGeoIP is the scheduler handler for PART 19's geoip_update task.
func (s *Server) refreshGeoIP(ctx context.Context) error {
	if s.GeoIP == nil {
		return nil
	}
	err := s.GeoIP.Refresh(ctx)
	s.refreshHealthSnapshot(ctx)
	return err
}

// geoIPLookup adapts the PART 20 service to the PART 12 middleware seam.
// It returns nil when GeoIP is off, which leaves the annotation stage a
// passthrough rather than a per-request no-op.
//
// The result is an annotation and never a verdict: country blocking is a
// separate policy decision the handler layer makes with this signal
// alongside others, exactly as PART 11 requires.
func (s *Server) geoIPLookup() func(string) (middleware.GeoResult, bool) {
	if s.GeoIP == nil {
		return nil
	}

	return func(address string) (middleware.GeoResult, bool) {
		ip := net.ParseIP(address)
		country, countryAvailable := s.GeoIP.LookupCountry(ip)
		var result geoip.Result
		if ip != nil {
			result = s.GeoIP.Lookup(ip)
		}
		result.CountryCode = country

		asn := ""
		if result.ASNNumber != 0 {
			asn = strconv.FormatUint(uint64(result.ASNNumber), 10)
		}
		return middleware.GeoResult{
			Country:                result.CountryCode,
			ASN:                    asn,
			Organization:           result.ASNOrganization,
			CountryLookupAvailable: countryAvailable,
		}, countryAvailable || result.ASNNumber != 0 || result.ASNOrganization != "" || result.City != "" || result.State1 != "" || result.State2 != "" || result.Postcode != "" || result.Timezone != ""
	}
}

// geoIPBlocked adapts geoip.Service.Blocked to the PART 12 middleware
// seam. It returns nil when GeoIP is off, which leaves the GeoIP stage
// a pure annotator — the same as an operator who leaves
// deny_countries/allow_countries empty, since Service.Blocked itself
// is a no-op with both lists empty.
func (s *Server) geoIPBlocked() func(string) bool {
	if s.GeoIP == nil {
		return nil
	}

	return func(address string) bool {
		ip := net.ParseIP(address)
		if ip == nil {
			return false
		}
		return s.GeoIP.Blocked(ip)
	}
}

// geoIPPolicyBlocked applies the explicit UNKNOWN and TOR policies. The
// country database must be healthy before UNKNOWN can deny a clearnet
// request; missing or stale data always fails open.
func (s *Server) geoIPPolicyBlocked() func(*http.Request, string, middleware.GeoResult, bool) bool {
	if s.GeoIP == nil {
		return nil
	}
	return func(req *http.Request, address string, result middleware.GeoResult, found bool) bool {
		if req != nil && s.Config.Server.Tor.OnionAddress != "" && s.URLVars != nil {
			_, host, _ := s.URLVars.URLVars(req)
			if strings.EqualFold(strings.TrimSuffix(host, "."), s.Config.Server.Tor.OnionAddress) {
				return s.Config.Server.GeoIP.TorBehavior == "block"
			}
		}
		ip := net.ParseIP(address)
		if ip == nil || !urlvars.IsPublicIP(ip) || s.Config.Server.GeoIP.UnknownBehavior != "block" {
			return false
		}
		if s.GeoIP.HealthStatus("country", time.Now().UTC()) != "ok" {
			return false
		}
		return !found || result.Country == ""
	}
}
