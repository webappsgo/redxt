package dns

import (
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDNSCookieMatchesRFC9018IPv4Vector(t *testing.T) {
	secret, err := hex.DecodeString("e5e973e5a6b2a43f48e7dc849e37bfcf")
	if err != nil {
		t.Fatal(err)
	}
	var key [16]byte
	copy(key[:], secret)
	clientCookie, err := hex.DecodeString("2464c4abcf10c957")
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(makeDNSCookie(key, clientCookie, netip.MustParseAddr("198.51.100.100"), time.Unix(1559731985, 0)))
	const want = "010000005cf79f111f8130c3eee29480"
	if got != want {
		t.Fatalf("RFC 9018 server cookie = %s, want %s", got, want)
	}
}

func TestServeDNSReturnsAndValidatesDNSCookie(t *testing.T) {
	server := testAuthoritative(Record{Name: "www", Type: "A", TTL: 60, RData: "192.0.2.44", Healthy: true})
	if err := server.SetDNSCookieSecret([]byte("0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	server.cookieManager.now = func() time.Time { return now }
	peer := &net.UDPAddr{IP: net.ParseIP("198.51.100.100"), Port: 53000}
	request := query("www.example.com", mdns.TypeA)
	request.SetEdns0(1232, false)
	request.IsEdns0().Option = append(request.IsEdns0().Option, &mdns.EDNS0_COOKIE{
		Code: mdns.EDNS0COOKIE, Cookie: "2464c4abcf10c957",
	})
	first := &captureDNSResponseWriter{network: "udp", remote: peer}
	server.ServeDNS(first, request)
	firstCookie := dnsCookieFromResponse(t, first.response)
	if len(firstCookie) != dnsCookieMinResponse {
		t.Fatalf("response COOKIE length = %d, want %d", len(firstCookie), dnsCookieMinResponse)
	}
	if hex.EncodeToString(firstCookie[:dnsCookieClientSize]) != "2464c4abcf10c957" {
		t.Fatalf("response client cookie = %x, want original client cookie", firstCookie[:dnsCookieClientSize])
	}
	if first.response.Rcode != mdns.RcodeSuccess || !first.response.Authoritative {
		t.Fatalf("cookie response code/AA = %d/%v, want authoritative NOERROR", first.response.Rcode, first.response.Authoritative)
	}
	request = query("www.example.com", mdns.TypeA)
	request.SetEdns0(1232, false)
	request.IsEdns0().Option = append(request.IsEdns0().Option, &mdns.EDNS0_COOKIE{
		Code: mdns.EDNS0COOKIE, Cookie: hex.EncodeToString(firstCookie),
	})
	second := &captureDNSResponseWriter{network: "udp", remote: peer}
	server.ServeDNS(second, request)
	if got := dnsCookieFromResponse(t, second.response); hex.EncodeToString(got) != hex.EncodeToString(firstCookie) {
		t.Fatalf("valid cookie response = %x, want stable cookie %x", got, firstCookie)
	}
	wrongPeer := &captureDNSResponseWriter{network: "udp", remote: &net.UDPAddr{IP: net.ParseIP("198.51.100.101"), Port: 53000}}
	server.ServeDNS(wrongPeer, request)
	if got := dnsCookieFromResponse(t, wrongPeer.response); hex.EncodeToString(got) == hex.EncodeToString(firstCookie) {
		t.Fatal("server accepted a cookie from a different client address")
	}
}

func TestServeDNSRejectsMalformedDNSCookieLength(t *testing.T) {
	server := testAuthoritative(Record{Name: "www", Type: "A", TTL: 60, RData: "192.0.2.44", Healthy: true})
	for _, cookie := range []string{"", "00", "000000000000000000000000000000", string(make([]byte, 82))} {
		request := query("www.example.com", mdns.TypeA)
		request.SetEdns0(1232, false)
		request.IsEdns0().Option = append(request.IsEdns0().Option, &mdns.EDNS0_COOKIE{
			Code: mdns.EDNS0COOKIE, Cookie: cookie,
		})
		writer := &captureDNSResponseWriter{network: "udp"}
		server.ServeDNS(writer, request)
		if writer.response == nil || writer.response.Rcode != mdns.RcodeFormatError {
			t.Errorf("COOKIE length %d response = %#v, want FORMERR", len(cookie)/2, writer.response)
		}
	}
}

func TestDNSCookieRefreshesAfterThirtyMinutes(t *testing.T) {
	server := testAuthoritative(Record{Name: "www", Type: "A", TTL: 60, RData: "192.0.2.44", Healthy: true})
	if err := server.SetDNSCookieSecret([]byte("0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	server.cookieManager.now = func() time.Time { return now }
	clientCookie, _ := hex.DecodeString("2464c4abcf10c957")
	stale := makeDNSCookie(server.cookieManager.secret, clientCookie, netip.MustParseAddr("192.0.2.10"), now.Add(-31*time.Minute))
	request := query("www.example.com", mdns.TypeA)
	request.SetEdns0(1232, false)
	fullCookie := append(append([]byte(nil), clientCookie...), stale...)
	request.IsEdns0().Option = append(request.IsEdns0().Option, &mdns.EDNS0_COOKIE{
		Code: mdns.EDNS0COOKIE, Cookie: hex.EncodeToString(fullCookie),
	})
	writer := &captureDNSResponseWriter{network: "udp", remote: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 53000}}
	server.ServeDNS(writer, request)
	got := dnsCookieFromResponse(t, writer.response)
	if string(got) == string(fullCookie) || binaryTimestamp(got[dnsCookieClientSize:]) != uint32(now.Unix()) {
		t.Fatalf("refreshed cookie = %x, want current timestamp %d", got, now.Unix())
	}
}

func TestDNSCookieMonthlyKeyRolloverRefreshesPreviousEpoch(t *testing.T) {
	server := testAuthoritative(Record{Name: "www", Type: "A", TTL: 60, RData: "192.0.2.44", Healthy: true})
	if err := server.SetDNSCookieSecret([]byte("0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	epochSeconds := uint32(dnsCookieSecretEpoch / time.Second)
	epochStart := epochSeconds * 11
	now := time.Unix(int64(epochStart+90), 0).UTC()
	server.cookieManager.now = func() time.Time { return now }
	clientCookie, _ := hex.DecodeString("2464c4abcf10c957")
	clientIP := netip.MustParseAddr("192.0.2.10")
	previousSecret := dnsCookieEpochSecret(server.cookieManager.secret, cookieSecretEpoch(epochStart-30))
	previousServerCookie := makeDNSCookie(previousSecret, clientCookie, clientIP, time.Unix(int64(epochStart-30), 0))
	request := query("www.example.com", mdns.TypeA)
	request.SetEdns0(1232, false)
	requestCookie := append(append([]byte(nil), clientCookie...), previousServerCookie...)
	request.IsEdns0().Option = append(request.IsEdns0().Option, &mdns.EDNS0_COOKIE{
		Code: mdns.EDNS0COOKIE, Cookie: hex.EncodeToString(requestCookie),
	})
	writer := &captureDNSResponseWriter{network: "udp", remote: &net.UDPAddr{IP: net.ParseIP(clientIP.String()), Port: 53000}}
	server.ServeDNS(writer, request)
	got := dnsCookieFromResponse(t, writer.response)
	if string(got) == string(requestCookie) || binaryTimestamp(got[dnsCookieClientSize:]) != epochStart+90 {
		t.Fatalf("cookie after monthly rollover = %x, want refreshed timestamp %d", got, epochStart+90)
	}
	if !server.cookieManager.valid(got[:dnsCookieClientSize], got[dnsCookieClientSize:], clientIP, now) {
		t.Fatal("refreshed monthly cookie is not valid")
	}
}

func dnsCookieFromResponse(t *testing.T, response *mdns.Msg) []byte {
	t.Helper()
	if response == nil {
		t.Fatal("DNS response is nil")
	}
	wire, err := response.Pack()
	if err != nil {
		t.Fatalf("pack DNS response: %v", err)
	}
	decodedResponse := new(mdns.Msg)
	if err := decodedResponse.Unpack(wire); err != nil {
		t.Fatalf("unpack DNS response: %v", err)
	}
	opt := decodedResponse.IsEdns0()
	if opt == nil {
		t.Fatal("DNS response has no OPT record")
	}
	for _, option := range opt.Option {
		if cookie, ok := option.(*mdns.EDNS0_COOKIE); ok {
			decoded, err := hex.DecodeString(cookie.Cookie)
			if err != nil {
				t.Fatalf("decode response COOKIE: %v", err)
			}
			return decoded
		}
	}
	t.Fatal("DNS response has no COOKIE option")
	return nil
}

func binaryTimestamp(cookie []byte) uint32 {
	return uint32(cookie[4])<<24 | uint32(cookie[5])<<16 | uint32(cookie[6])<<8 | uint32(cookie[7])
}
