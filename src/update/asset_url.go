package update

import (
	"net"
	"net/url"
	"strings"
)

func validReleaseAssetURL(apiBase, assetURL string) bool {
	base, err := url.Parse(apiBase)
	if err != nil || base.Hostname() == "" {
		return false
	}
	asset, err := url.Parse(assetURL)
	if err != nil || asset.Hostname() == "" || asset.User != nil || asset.Fragment != "" {
		return false
	}
	if base.Scheme == "http" {
		ip := net.ParseIP(base.Hostname())
		loopback := base.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
		return loopback && asset.Scheme == "http" && strings.EqualFold(asset.Host, base.Host)
	}
	if base.Scheme != "https" || asset.Scheme != "https" {
		return false
	}
	host := strings.ToLower(asset.Hostname())
	return host == "github.com" || strings.HasSuffix(host, ".github.com") || host == "githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com")
}
