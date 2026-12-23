package urlvars

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/netaddr"
	"github.com/webappsgo/redxt/src/retry"
)

var publicIPServices = []string{
	"http://ifcfg.us",
	"http://ifconfig.co",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
	"http://ipconfig.me/ip",
}

// IsPublicIP reports whether ip is globally reachable unicast, including
// IANA special-purpose range semantics and their globally reachable exceptions.
func IsPublicIP(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return netaddr.IsGloballyReachable(address)
}

// SelectPublicIPs returns the first public IPv4 and the first public
// IPv6 from ips, in the order given. Either result is empty when no
// address of that family qualifies.
func SelectPublicIPs(ips []net.IP) (ipv4, ipv6 string) {
	for _, ip := range ips {
		if !IsPublicIP(ip) {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			if ipv4 == "" {
				ipv4 = v4.String()
			}
			continue
		}
		if ipv6 == "" {
			ipv6 = ip.String()
		}
	}
	return ipv4, ipv6
}

// DiscoverPublicIPs queries the documented public-IP services once per
// address family. Interface IPv6 is used only when no service answers over
// IPv6; interface IPv4 is never substituted for an external result.
func DiscoverPublicIPs(ctx context.Context) (ipv4, ipv6 string) {
	return discoverPublicIPs(ctx, discoverPublicIP, interfaceIPs)
}

func discoverPublicIPs(ctx context.Context, lookup func(context.Context, int) string, interfaces func() []net.IP) (ipv4, ipv6 string) {
	type result struct {
		family int
		ip     string
	}
	results := make(chan result, 2)
	for _, family := range []int{4, 6} {
		go func(family int) {
			results <- result{family: family, ip: lookup(ctx, family)}
		}(family)
	}
	for i := 0; i < 2; i++ {
		result := <-results
		if result.family == 4 {
			ipv4 = result.ip
		} else {
			ipv6 = result.ip
		}
	}
	if ipv6 == "" {
		_, ipv6 = SelectPublicIPs(interfaces())
	}
	return ipv4, ipv6
}

func discoverPublicIP(ctx context.Context, family int) string {
	network := "ip4"
	if family == 6 {
		network = "ip6"
	}
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, networkName, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				dialNetwork := "tcp4"
				if family == 6 {
					dialNetwork = "tcp6"
				}
				conn, dialErr := (&net.Dialer{}).DialContext(ctx, dialNetwork, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("no reachable IPv%d address for %s", family, host)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) > 3 || len(via) == 0 || !allowedPublicIPRedirect(via[len(via)-1].URL, request.URL) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return queryPublicIP(ctx, client, publicIPServices, family)
}

func allowedPublicIPRedirect(from, to *url.URL) bool {
	if from == nil || to == nil || !strings.EqualFold(from.Hostname(), to.Hostname()) {
		return false
	}
	fromPort, toPort := from.Port(), to.Port()
	if fromPort == "" {
		switch from.Scheme {
		case "https":
			fromPort = "443"
		case "http":
			fromPort = "80"
		}
	}
	if toPort == "" {
		switch to.Scheme {
		case "https":
			toPort = "443"
		case "http":
			toPort = "80"
		}
	}
	return from.Scheme == "https" && to.Scheme == "https" && fromPort == toPort ||
		from.Scheme == "http" && to.Scheme == "http" && fromPort == toPort ||
		from.Scheme == "http" && to.Scheme == "https" && fromPort == "80" && toPort == "443"
}

func queryPublicIP(ctx context.Context, client *http.Client, endpoints []string, family int) string {
	for _, endpoint := range endpoints {
		requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		var body []byte
		err := retry.DoHTTPRead(requestCtx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
			return http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
		}, func(response *http.Response) error {
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("public IP service returned HTTP %d", response.StatusCode)
			}
			var readErr error
			body, readErr = io.ReadAll(io.LimitReader(response.Body, 129))
			return readErr
		})
		if err != nil {
			cancel()
			continue
		}
		cancel()
		if len(body) > 128 {
			continue
		}
		ip := parsePublicIPResponse(body, family)
		if ip != "" {
			return ip
		}
	}
	return ""
}

func parsePublicIPResponse(body []byte, family int) string {
	value := strings.TrimSpace(string(body))
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		return ""
	}
	ip := net.ParseIP(value)
	if !IsPublicIP(ip) {
		return ""
	}
	if family == 4 {
		if ip.To4() == nil {
			return ""
		}
		return ip.To4().String()
	}
	if family == 6 && ip.To4() == nil {
		return ip.String()
	}
	return ""
}

// interfaceIPs collects the unicast addresses of every interface that
// is up and not a loopback.
func interfaceIPs() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	out := []net.IP{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			switch v := addr.(type) {
			case *net.IPNet:
				out = append(out, v.IP)
			case *net.IPAddr:
				out = append(out, v.IP)
			}
		}
	}
	return out
}
