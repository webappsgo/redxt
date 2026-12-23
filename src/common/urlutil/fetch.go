package urlutil

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/retry"
)

const DefaultMaxSize int64 = 256 << 10

var allowedImageTypes = map[string]struct{}{
	"image/png": {}, "image/jpeg": {}, "image/webp": {}, "image/x-icon": {}, "image/vnd.microsoft.icon": {}, "image/svg+xml": {},
}

// FetchRemoteImage fetches a public HTTPS image while dialing only an IP
// address validated for that exact request hop.
func FetchRemoteImage(ctx context.Context, rawURL string) ([]byte, string, error) {
	return fetchRemoteImage(ctx, rawURL, net.DefaultResolver)
}

func fetchRemoteImage(ctx context.Context, rawURL string, resolver *net.Resolver) ([]byte, string, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if err := validateImageURL(req.URL); err != nil {
				return err
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	client.Transport = transport
	defer transport.CloseIdleConnections()

	current, err := url.Parse(rawURL)
	if err != nil || validateImageURL(current) != nil {
		return nil, "", fmt.Errorf("remote image URL is invalid or disallowed")
	}
	current.Scheme = strings.ToLower(current.Scheme)
	rawURL = current.String()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		if err := validateImageURL(req.URL); err != nil {
			return err
		}
		req.URL.Scheme = strings.ToLower(req.URL.Scheme)
		current = req.URL
		return nil
	}
	// DialContext uses current URL host for verification and resolves it once,
	// then connects directly to that validated address.
	transport.DialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || current == nil || !strings.EqualFold(host, current.Hostname()) {
			return nil, fmt.Errorf("remote image host changed during connection")
		}
		ips, err := resolver.LookupNetIP(dialCtx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("remote image host could not be resolved")
		}
		for _, ip := range ips {
			if !publicIP(ip) {
				return nil, fmt.Errorf("remote image host resolves to a restricted address")
			}
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(dialCtx, network, net.JoinHostPort(ips[0].String(), port))
	}

	var mediaType string
	var data []byte
	err = retry.DoHTTPRead(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if requestErr != nil {
			return nil, requestErr
		}
		req.Header.Set("Accept", "image/png, image/jpeg, image/webp, image/x-icon, image/vnd.microsoft.icon, image/svg+xml")
		return req, nil
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("remote image returned HTTP %d", resp.StatusCode)
		}
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
		if _, ok := allowedImageTypes[mediaType]; !ok {
			return fmt.Errorf("remote image content type is not allowed")
		}
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(resp.Body, DefaultMaxSize+1))
		if readErr != nil {
			return fmt.Errorf("remote image response could not be read: %w", readErr)
		}
		if int64(len(data)) > DefaultMaxSize {
			return fmt.Errorf("remote image exceeds the size limit")
		}
		if !imagePayloadMatches(mediaType, data) {
			return fmt.Errorf("remote image content does not match its declared type")
		}
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("remote image fetch failed: %w", err)
	}
	return data, mediaType, nil
}

func imagePayloadMatches(mediaType string, data []byte) bool {
	switch mediaType {
	case "image/png":
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case "image/webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case "image/x-icon", "image/vnd.microsoft.icon":
		return len(data) >= 6 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	case "image/svg+xml":
		return safeStaticSVG(data)
	default:
		return false
	}
}

func safeStaticSVG(data []byte) bool {
	if len(data) == 0 || int64(len(data)) > DefaultMaxSize {
		return false
	}
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	rootSeen, rootClosed := false, false
	allowed := map[string]bool{
		"svg": true, "g": true, "path": true, "circle": true, "rect": true,
		"ellipse": true, "line": true, "polyline": true, "polygon": true,
		"defs": true, "lineargradient": true, "radialgradient": true, "stop": true,
		"clippath": true, "mask": true, "marker": true, "pattern": true,
		"symbol": true, "use": true, "title": true, "desc": true, "text": true,
		"tspan": true, "filter": true, "fegaussianblur": true, "feoffset": true,
		"femerge": true, "femergenode": true, "feflood": true,
		"fecomposite": true, "fecolormatrix": true, "feblend": true,
	}
	for {
		token, err := decoder.Token()
		if err != nil {
			return err == io.EOF && rootSeen && rootClosed
		}
		switch value := token.(type) {
		case xml.Directive:
			return false
		case xml.ProcInst:
			if !strings.EqualFold(value.Target, "xml") {
				return false
			}
		case xml.StartElement:
			name := strings.ToLower(value.Name.Local)
			if !allowed[name] || rootClosed || (name == "svg" && rootSeen) {
				return false
			}
			if !rootSeen {
				if name != "svg" {
					return false
				}
				rootSeen = true
			}
			for _, attr := range value.Attr {
				attrName := strings.ToLower(attr.Name.Local)
				attrValue := strings.ToLower(strings.TrimSpace(attr.Value))
				if strings.HasPrefix(attrName, "on") || attrName == "style" {
					return false
				}
				if attrName == "href" && (name != "use" || !strings.HasPrefix(attrValue, "#")) {
					return false
				}
				if strings.Contains(attrValue, "url(") && !strings.Contains(attrValue, "url(#") {
					return false
				}
			}
		case xml.EndElement:
			if strings.EqualFold(value.Name.Local, "svg") {
				rootClosed = true
			}
		}
	}
}

func validateImageURL(u *url.URL) error {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Hostname() == "" {
		return fmt.Errorf("remote image URL must use HTTPS without credentials")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("remote image host is restricted")
	}
	if ip, err := netip.ParseAddr(host); err == nil && !publicIP(ip) {
		return fmt.Errorf("remote image host is restricted")
	}
	return nil
}

func publicIP(ip netip.Addr) bool {
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, prefix := range []string{"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "2001:db8::/32"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}
