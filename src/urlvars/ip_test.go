package urlvars

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "8.8.8.8", want: true},
		{ip: "203.0.113.7", want: false},
		{ip: "2001:db8::1", want: false},
		{ip: "192.0.0.9", want: true},
		{ip: "192.0.0.8", want: false},
		{ip: "198.18.0.1", want: false},
		{ip: "2001:3::1", want: true},
		{ip: "3fff::1", want: false},
		{ip: "10.1.2.3", want: false},
		{ip: "172.16.0.1", want: false},
		{ip: "172.32.0.1", want: true},
		{ip: "192.168.1.1", want: false},
		{ip: "127.0.0.1", want: false},
		{ip: "169.254.1.1", want: false},
		{ip: "0.0.0.0", want: false},
		{ip: "255.255.255.255", want: false},
		{ip: "224.0.0.1", want: false},
		{ip: "::1", want: false},
		{ip: "fe80::1", want: false},
		{ip: "fd00::1", want: false},
		{ip: "::", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			if got := IsPublicIP(net.ParseIP(tc.ip)); got != tc.want {
				t.Fatalf("IsPublicIP(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestIsPublicIPNil(t *testing.T) {
	if IsPublicIP(nil) {
		t.Fatal("a nil IP is never public")
	}
}

func TestSelectPublicIPs(t *testing.T) {
	tests := []struct {
		name     string
		ips      []string
		wantIPv4 string
		wantIPv6 string
	}{
		{
			name: "no addresses",
		},
		{
			name: "private only",
			ips:  []string{"127.0.0.1", "10.0.0.5", "fe80::1", "fd00::1"},
		},
		{
			name:     "first public of each family wins",
			ips:      []string{"10.0.0.5", "203.0.113.7", "1.1.1.1", "1.0.0.1", "fd00::1", "2001:db8::1", "2606:4700:4700::1111", "2001:4860:4860::8888"},
			wantIPv4: "1.1.1.1",
			wantIPv6: "2606:4700:4700::1111",
		},
		{
			name:     "ipv6 only",
			ips:      []string{"fe80::1", "2001:db8::9", "2606:4700:4700::9"},
			wantIPv6: "2606:4700:4700::9",
		},
		{
			name:     "ipv4 only",
			ips:      []string{"192.168.0.9", "198.51.100.4", "1.1.1.4"},
			wantIPv4: "1.1.1.4",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ips := make([]net.IP, 0, len(tc.ips))
			for _, raw := range tc.ips {
				ips = append(ips, net.ParseIP(raw))
			}

			ipv4, ipv6 := SelectPublicIPs(ips)
			if ipv4 != tc.wantIPv4 || ipv6 != tc.wantIPv6 {
				t.Fatalf("SelectPublicIPs = (%q, %q), want (%q, %q)", ipv4, ipv6, tc.wantIPv4, tc.wantIPv6)
			}
		})
	}
}

func TestDiscoverPublicIPsUsesPerFamilyLookupAndIPv6Fallback(t *testing.T) {
	var calls4, calls6, interfaceCalls atomic.Int32
	lookup := func(_ context.Context, family int) string {
		switch family {
		case 4:
			calls4.Add(1)
			return "1.1.1.11"
		case 6:
			calls6.Add(1)
			return ""
		default:
			t.Errorf("unexpected lookup family %d", family)
			return ""
		}
	}
	interfaces := func() []net.IP {
		interfaceCalls.Add(1)
		return []net.IP{net.ParseIP("203.0.113.9"), net.ParseIP("2606:4700:4700::9")}
	}

	ipv4, ipv6 := discoverPublicIPs(context.Background(), lookup, interfaces)
	if ipv4 != "1.1.1.11" || ipv6 != "2606:4700:4700::9" {
		t.Fatalf("discoverPublicIPs() = (%q, %q), want external IPv4 and interface IPv6 fallback", ipv4, ipv6)
	}
	if calls4.Load() != 1 || calls6.Load() != 1 || interfaceCalls.Load() != 1 {
		t.Fatalf("lookup calls = (%d, %d), interface calls = %d", calls4.Load(), calls6.Load(), interfaceCalls.Load())
	}

	interfaceCalls.Store(0)
	ipv4, ipv6 = discoverPublicIPs(context.Background(), func(_ context.Context, family int) string {
		if family == 4 {
			return "1.1.1.12"
		}
		return "2606:4700:4700::12"
	}, interfaces)
	if ipv4 != "1.1.1.12" || ipv6 != "2606:4700:4700::12" || interfaceCalls.Load() != 0 {
		t.Fatalf("discoverPublicIPs() with external answers = (%q, %q), interface calls = %d", ipv4, ipv6, interfaceCalls.Load())
	}
}

func TestQueryPublicIPSkipsNon200AndNonBareResponses(t *testing.T) {
	var requested []string
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requested = append(requested, request.URL.Host)
		status, body := http.StatusOK, "<html>bad response</html>"
		switch request.URL.Host {
		case "first.test":
			status, body = http.StatusForbidden, "203.0.113.4"
		case "third.test":
			body = " 1.1.1.9\n"
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}

	got := queryPublicIP(context.Background(), client, []string{
		"http://first.test", "http://second.test", "http://third.test",
	}, 4)
	if got != "1.1.1.9" {
		t.Fatalf("queryPublicIP() = %q, want 1.1.1.9", got)
	}
	if strings.Join(requested, ",") != "first.test,second.test,third.test" {
		t.Fatalf("requested services = %v", requested)
	}
}

func TestPublicIPServicesFollowDocumentedOrder(t *testing.T) {
	want := []string{
		"http://ifcfg.us",
		"http://ifconfig.co",
		"http://ifconfig.me/ip",
		"http://api.ipify.org",
		"http://icanhazip.com",
		"http://checkip.amazonaws.com",
		"http://ipconfig.me/ip",
	}
	if strings.Join(publicIPServices, ",") != strings.Join(want, ",") {
		t.Fatalf("publicIPServices = %v, want %v", publicIPServices, want)
	}
}

func TestAllowedPublicIPRedirect(t *testing.T) {
	tests := []struct {
		from string
		to   string
		want bool
	}{
		{from: "http://ifcfg.us/", to: "https://ifcfg.us/", want: true},
		{from: "http://ifcfg.us/", to: "http://ifcfg.us/ip", want: true},
		{from: "https://ifcfg.us/", to: "https://ifcfg.us/ip", want: true},
		{from: "https://ifcfg.us/", to: "http://ifcfg.us/ip"},
		{from: "http://ifcfg.us/", to: "https://other.test/ip"},
		{from: "http://ifcfg.us:8080/", to: "https://ifcfg.us/ip"},
		{from: "http://ifcfg.us/", to: "https://ifcfg.us:8443/ip"},
	}
	for _, test := range tests {
		t.Run(test.from+" -> "+test.to, func(t *testing.T) {
			from, err := url.Parse(test.from)
			if err != nil {
				t.Fatal(err)
			}
			to, err := url.Parse(test.to)
			if err != nil {
				t.Fatal(err)
			}
			if got := allowedPublicIPRedirect(from, to); got != test.want {
				t.Fatalf("allowedPublicIPRedirect() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestParsePublicIPResponseRequiresBareMatchingPublicAddress(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		family int
		want   string
	}{
		{name: "ipv4", body: "1.1.1.8\n", family: 4, want: "1.1.1.8"},
		{name: "ipv6", body: "2606:4700:4700::8", family: 6, want: "2606:4700:4700::8"},
		{name: "wrong family", body: "2606:4700:4700::8", family: 4},
		{name: "documentation IPv4", body: "203.0.113.8", family: 4},
		{name: "documentation IPv6", body: "2001:db8::8", family: 6},
		{name: "private", body: "10.0.0.1", family: 4},
		{name: "multiple values", body: "203.0.113.8\nextra", family: 4},
		{name: "labeled response", body: "ip=203.0.113.8", family: 4},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := parsePublicIPResponse([]byte(test.body), test.family); got != test.want {
				t.Fatalf("parsePublicIPResponse() = %q, want %q", got, test.want)
			}
		})
	}
}
