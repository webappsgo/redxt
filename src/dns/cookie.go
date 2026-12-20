package dns

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	dnsCookieClientSize  = 8
	dnsCookieServerSize  = 16
	dnsCookieMinResponse = dnsCookieClientSize + dnsCookieServerSize
	dnsCookieMaxSize     = 40
	dnsCookieLifetime    = time.Hour
	dnsCookieRefreshAge  = 30 * time.Minute
	dnsCookieFutureSkew  = 5 * time.Minute
	dnsCookieSecretEpoch = 30 * 24 * time.Hour
)

type dnsCookieManager struct {
	secret [16]byte
	now    func() time.Time
}

func newDNSCookieManager(secret []byte) (*dnsCookieManager, error) {
	if len(secret) != 16 {
		return nil, errors.New("dns: DNS cookie secret must contain 16 bytes")
	}
	manager := &dnsCookieManager{now: time.Now}
	copy(manager.secret[:], secret)
	return manager, nil
}

func randomDNSCookieManager() *dnsCookieManager {
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil
	}
	manager, err := newDNSCookieManager(secret)
	if err != nil {
		return nil
	}
	return manager
}

// SetDNSCookieSecret installs the interoperable 128-bit RFC 9018 server key.
// Call it before starting DNS listeners.
func (a *Authoritative) SetDNSCookieSecret(secret []byte) error {
	if a == nil {
		return errors.New("dns: DNS cookie secret requires an authoritative server")
	}
	manager, err := newDNSCookieManager(secret)
	if err != nil {
		return err
	}
	a.cookieManager = manager
	return nil
}

func (a *Authoritative) applyDNSCookie(request, response *mdns.Msg, remote net.Addr) *mdns.Msg {
	if a == nil || a.cookieManager == nil || request == nil || response == nil {
		return response
	}
	requestOPT := request.IsEdns0()
	if requestOPT == nil {
		return response
	}
	var cookie *mdns.EDNS0_COOKIE
	for _, option := range requestOPT.Option {
		if value, ok := option.(*mdns.EDNS0_COOKIE); ok {
			cookie = value
			break
		}
	}
	if cookie == nil {
		return response
	}
	clientCookie, err := hex.DecodeString(cookie.Cookie)
	if err != nil || len(clientCookie) != dnsCookieClientSize &&
		(len(clientCookie) < dnsCookieMinResponse || len(clientCookie) > dnsCookieMaxSize) {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	clientIP := cookieClientIP(remote)
	if !clientIP.IsValid() {
		return rcodeResponse(request, mdns.RcodeFormatError, false)
	}
	manager := a.cookieManager
	now := manager.now().UTC()
	serverCookie := clientCookie[dnsCookieClientSize:]
	if len(serverCookie) == dnsCookieServerSize && manager.valid(clientCookie[:dnsCookieClientSize], serverCookie, clientIP, now) {
		age := dnsCookieAge(binary.BigEndian.Uint32(serverCookie[4:8]), now)
		if age <= dnsCookieRefreshAge && age >= -dnsCookieFutureSkew &&
			cookieSecretEpoch(binary.BigEndian.Uint32(serverCookie[4:8])) == cookieSecretEpoch(uint32(now.Unix())) {
			return addDNSCookieOPT(requestOPT, response, clientCookie)
		}
	}
	generated := manager.makeCookie(clientCookie[:dnsCookieClientSize], clientIP, now)
	fullCookie := make([]byte, dnsCookieClientSize+len(generated))
	copy(fullCookie, clientCookie[:dnsCookieClientSize])
	copy(fullCookie[dnsCookieClientSize:], generated)
	return addDNSCookieOPT(requestOPT, response, fullCookie)
}

func (m *dnsCookieManager) makeCookie(clientCookie []byte, clientIP netip.Addr, now time.Time) []byte {
	secret := dnsCookieEpochSecret(m.secret, cookieSecretEpoch(uint32(now.Unix())))
	return makeDNSCookie(secret, clientCookie, clientIP, now)
}

func (m *dnsCookieManager) valid(clientCookie, serverCookie []byte, clientIP netip.Addr, now time.Time) bool {
	if len(serverCookie) != dnsCookieServerSize {
		return false
	}
	timestamp := binary.BigEndian.Uint32(serverCookie[4:8])
	secret := dnsCookieEpochSecret(m.secret, cookieSecretEpoch(timestamp))
	return validDNSCookie(secret, clientCookie, serverCookie, clientIP, now)
}

func cookieSecretEpoch(timestamp uint32) uint32 {
	return timestamp / uint32(dnsCookieSecretEpoch/time.Second)
}

func dnsCookieEpochSecret(master [16]byte, epoch uint32) [16]byte {
	mac := hmac.New(sha256.New, master[:])
	_, _ = mac.Write([]byte("redxt DNS cookie server key v1\x00"))
	var encodedEpoch [4]byte
	binary.BigEndian.PutUint32(encodedEpoch[:], epoch)
	_, _ = mac.Write(encodedEpoch[:])
	var secret [16]byte
	copy(secret[:], mac.Sum(nil)[:len(secret)])
	return secret
}

func addDNSCookieOPT(requestOPT *mdns.OPT, response *mdns.Msg, cookie []byte) *mdns.Msg {
	var responseOPT *mdns.OPT
	for _, extra := range response.Extra {
		if option, ok := extra.(*mdns.OPT); ok {
			responseOPT = option
			break
		}
	}
	if responseOPT == nil {
		responseOPT = &mdns.OPT{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeOPT, Class: requestOPT.UDPSize()}}
		responseOPT.SetDo(requestOPT.Do())
		response.Extra = append(response.Extra, responseOPT)
	}
	responseOPT.Option = append(responseOPT.Option, &mdns.EDNS0_COOKIE{
		Code: mdns.EDNS0COOKIE, Cookie: hex.EncodeToString(cookie),
	})
	return response
}

func cookieClientIP(remote net.Addr) netip.Addr {
	if remote == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return netip.Addr{}
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return address.Unmap()
}

func makeDNSCookie(secret [16]byte, clientCookie []byte, clientIP netip.Addr, now time.Time) []byte {
	cookie := make([]byte, dnsCookieServerSize)
	cookie[0] = 1
	binary.BigEndian.PutUint32(cookie[4:8], uint32(now.Unix()))
	input := make([]byte, 0, dnsCookieClientSize+8+net.IPv6len)
	input = append(input, clientCookie...)
	input = append(input, cookie[:8]...)
	input = append(input, clientIP.AsSlice()...)
	binary.LittleEndian.PutUint64(cookie[8:], sipHash24(secret, input))
	return cookie
}

func validDNSCookie(secret [16]byte, clientCookie, serverCookie []byte, clientIP netip.Addr, now time.Time) bool {
	if len(clientCookie) != dnsCookieClientSize || len(serverCookie) != dnsCookieServerSize || serverCookie[0] != 1 {
		return false
	}
	age := dnsCookieAge(binary.BigEndian.Uint32(serverCookie[4:8]), now)
	if age < -dnsCookieFutureSkew || age > dnsCookieLifetime {
		return false
	}
	input := make([]byte, 0, dnsCookieClientSize+8+net.IPv6len)
	input = append(input, clientCookie...)
	input = append(input, serverCookie[:8]...)
	input = append(input, clientIP.AsSlice()...)
	want := make([]byte, 8)
	binary.LittleEndian.PutUint64(want, sipHash24(secret, input))
	return subtle.ConstantTimeCompare(want, serverCookie[8:]) == 1
}

func dnsCookieAge(timestamp uint32, now time.Time) time.Duration {
	seconds := int32(uint32(now.Unix()) - timestamp)
	return time.Duration(seconds) * time.Second
}

func sipHash24(key [16]byte, message []byte) uint64 {
	messageLength := len(message)
	k0 := binary.LittleEndian.Uint64(key[:8])
	k1 := binary.LittleEndian.Uint64(key[8:])
	v0 := uint64(0x736f6d6570736575) ^ k0
	v1 := uint64(0x646f72616e646f6d) ^ k1
	v2 := uint64(0x6c7967656e657261) ^ k0
	v3 := uint64(0x7465646279746573) ^ k1
	for len(message) >= 8 {
		word := binary.LittleEndian.Uint64(message[:8])
		v3 ^= word
		sipRound(&v0, &v1, &v2, &v3)
		sipRound(&v0, &v1, &v2, &v3)
		v0 ^= word
		message = message[8:]
	}
	last := uint64(messageLength) << 56
	for index, value := range message {
		last |= uint64(value) << (8 * index)
	}
	v3 ^= last
	sipRound(&v0, &v1, &v2, &v3)
	sipRound(&v0, &v1, &v2, &v3)
	v0 ^= last
	v2 ^= 0xff
	for range 4 {
		sipRound(&v0, &v1, &v2, &v3)
	}
	return v0 ^ v1 ^ v2 ^ v3
}

func sipRound(v0, v1, v2, v3 *uint64) {
	*v0 += *v1
	*v1 = rotateLeft64(*v1, 13)
	*v1 ^= *v0
	*v0 = rotateLeft64(*v0, 32)
	*v2 += *v3
	*v3 = rotateLeft64(*v3, 16)
	*v3 ^= *v2
	*v0 += *v3
	*v3 = rotateLeft64(*v3, 21)
	*v3 ^= *v0
	*v2 += *v1
	*v1 = rotateLeft64(*v1, 17)
	*v1 ^= *v2
	*v2 = rotateLeft64(*v2, 32)
}

func rotateLeft64(value uint64, bits int) uint64 {
	return value<<bits | value>>(64-bits)
}
