package startup

import (
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/overlay"
	serverbanner "github.com/webappsgo/redxt/src/server/banner"
)

func (s *Server) serverBannerInfo(out io.Writer) serverbanner.ServerBannerInfo {
	proto := "http"
	urls := s.listenURLs()
	for _, raw := range urls {
		if parsed, err := url.Parse(raw); err == nil && parsed.Scheme == "https" {
			proto = "https"
			break
		}
	}
	fqdn := ""
	if s.URLVars != nil {
		fqdn = s.URLVars.StartupFQDN()
	}
	resolvedURLs := make([]string, 0, len(urls))
	if fqdn != "" {
		for _, raw := range urls {
			parsed, err := url.Parse(raw)
			if err != nil {
				continue
			}
			port := parsed.Port()
			host := fqdn
			if ip := net.ParseIP(strings.Trim(fqdn, "[]")); ip != nil && ip.To4() == nil {
				host = "[" + strings.Trim(fqdn, "[]") + "]"
			}
			if port != "" {
				host = net.JoinHostPort(strings.Trim(host, "[]"), port)
			}
			parsed.Host = host
			parsed.Path = strings.TrimRight(s.Config.Server.BaseURL, "/")
			resolvedURLs = append(resolvedURLs, parsed.String())
		}
	}
	onion, eepsite := s.startupOverlayAddresses()
	setupURL := ""
	if s.FirstRun && fqdn != "" {
		origin := proto + "://" + fqdn
		for _, raw := range resolvedURLs {
			parsed, err := url.Parse(raw)
			if err == nil && parsed.Scheme == proto {
				origin = parsed.Scheme + "://" + parsed.Host
				break
			}
		}
		setupURL = origin + s.Config.AdminBasePath() + "/setup"
	}
	started := s.Started
	if started.IsZero() {
		started = time.Now()
	}
	zone := os.Getenv("TZ")
	if zone == "" {
		zone = "America/New_York"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location, _ = time.LoadLocation("America/New_York")
	}
	configColor, _ := color.ParseOutputColor(s.Config.Server.Output.Color)
	return serverbanner.ServerBannerInfo{
		AppName:         s.Config.Server.ApplicationName,
		Version:         version.Version(),
		AppMode:         s.Mode.GetAppModeString(),
		StartupDatetime: started.In(location).Format("January 02, 2006 at 15:04:05 MST"),
		URLs:            resolvedURLs,
		OnionURL:        withHTTP(onion),
		I2PURL:          withHTTP(eepsite),
		SetupURL:        setupURL,
		Lang:            s.Config.Server.I18n.DefaultLanguage,
		ForceColor:      s.forceColor,
		ConfigColor:     configColor,
		Emoji:           s.Config.Server.Output.Emoji,
		Out:             out,
	}
}

func withHTTP(address string) string {
	if address == "" {
		return ""
	}
	return "http://" + address
}

func (s *Server) startupOverlayAddresses() (string, string) {
	tor, i2p, torState, i2pState := s.overlaySnapshot()
	if torState != "starting" && i2pState != "starting" {
		return runningOverlayAddresses(tor, i2p, torState, i2pState)
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		tor, i2p, torState, i2pState = s.overlaySnapshot()
		onion, eepsite := runningOverlayAddresses(tor, i2p, torState, i2pState)
		if (torState != "starting" || onion != "") && (i2pState != "starting" || eepsite != "") {
			return onion, eepsite
		}
		select {
		case <-deadline.C:
			return onion, eepsite
		case <-ticker.C:
		}
	}
}

func runningOverlayAddresses(tor *overlay.TorManager, i2p *overlay.I2PManager, torState, i2pState string) (string, string) {
	var onion, eepsite string
	if tor != nil && (torState == "starting" || torState == "running") {
		onion = tor.OnionAddress()
	}
	if i2p != nil && (i2pState == "starting" || i2pState == "running") {
		eepsite = i2p.EepsiteAddress()
	}
	return onion, eepsite
}
