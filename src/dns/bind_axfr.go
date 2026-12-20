package dns

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/netaddr"
)

// BINDAXFROptions contains explicit operator network policy for a transfer.
type BINDAXFROptions struct {
	AllowPrivateTargets bool
}

// FetchBINDAXFR retrieves one complete, bounded BIND zone snapshot. TSIG is
// optional; when supplied, all credential fields must be valid and complete.
func FetchBINDAXFR(ctx context.Context, endpoint, zoneName, keyName, algorithm, secret string) ([]mdns.RR, error) {
	return FetchBINDAXFRWithOptions(ctx, endpoint, zoneName, keyName, algorithm, secret, BINDAXFROptions{})
}

// FetchBINDAXFRWithOptions retrieves a complete zone after validating every
// resolved address and connecting directly to one of the validated addresses.
func FetchBINDAXFRWithOptions(ctx context.Context, endpoint, zoneName, keyName, algorithm, secret string, options BINDAXFROptions) ([]mdns.RR, error) {
	return fetchBINDAXFRWithNetwork(ctx, endpoint, zoneName, keyName, algorithm, secret, options,
		func(ctx context.Context, network, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, network, host)
		},
		func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
		},
	)
}

func fetchBINDAXFRWithNetwork(
	ctx context.Context,
	endpoint, zoneName, keyName, algorithm, secret string,
	options BINDAXFROptions,
	lookup func(context.Context, string, string) ([]net.IP, error),
	dial func(context.Context, string, string) (net.Conn, error),
) ([]mdns.RR, error) {
	zoneName = mdns.CanonicalName(strings.TrimSpace(zoneName))
	if zoneName == "." || !validBINDZoneName(zoneName) {
		return nil, errors.New("dns: migration zone name is invalid")
	}
	if lookup == nil || dial == nil {
		return nil, errors.New("dns: migration network functions are required")
	}
	endpoint, err := canonicalTransferEndpoint(endpoint)
	if err != nil {
		return nil, errors.New("dns: migration master endpoint is invalid")
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, errors.New("dns: migration master endpoint is invalid")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("dns: migration master endpoint is invalid")
	}
	keyName = strings.TrimSpace(keyName)
	algorithm = strings.TrimSpace(algorithm)
	useTSIG := keyName != "" || algorithm != "" || secret != ""
	keyName = mdns.CanonicalName(keyName)
	algorithm = canonicalTSIGAlgorithm(algorithm)
	if useTSIG {
		if keyName == "." || !validBINDZoneName(keyName) || secret == "" {
			return nil, errors.New("dns: migration TSIG credential is incomplete")
		}
		if _, err := tsigHash(algorithm); err != nil {
			return nil, errors.New("dns: migration TSIG algorithm is unsupported")
		}
		decoded, decodeErr := base64.StdEncoding.DecodeString(secret)
		if decodeErr != nil {
			decoded, decodeErr = base64.RawStdEncoding.DecodeString(secret)
		}
		if decodeErr != nil || len(decoded) == 0 {
			return nil, errors.New("dns: migration TSIG secret is invalid")
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	addresses, err := lookup(ctx, "ip", host)
	if err != nil || !validBINDTargetAddresses(addresses, options.AllowPrivateTargets) {
		return nil, errors.New("dns: migration master destination is not allowed")
	}
	var connection net.Conn
	for _, address := range addresses {
		connection, err = dial(ctx, "tcp", net.JoinHostPort(address.String(), port))
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("dns: migration master connection failed")
	}
	return fetchBINDAXFROnConnection(ctx, endpoint, zoneName, keyName, algorithm, secret, useTSIG, connection)
}

func fetchBINDAXFROnConnection(parent context.Context, endpoint, zoneName, keyName, algorithm, secret string, useTSIG bool, connection net.Conn) ([]mdns.RR, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	defer func() { _ = connection.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	query := new(mdns.Msg)
	query.SetQuestion(zoneName, mdns.TypeAXFR)
	var secrets map[string]string
	if useTSIG {
		query.SetTsig(keyName, algorithm, 300, time.Now().UTC().Unix())
		secrets = map[string]string{keyName: secret}
	}
	transfer := &mdns.Transfer{
		Conn: &mdns.Conn{Conn: connection}, ReadTimeout: 10 * time.Second,
		WriteTimeout: 5 * time.Second, TsigSecret: secrets,
	}
	envelopes, err := transfer.In(query, endpoint)
	if err != nil {
		return nil, errors.New("dns: migration AXFR request failed")
	}
	records := make([]mdns.RR, 0)
	bytes := 0
	for {
		select {
		case <-ctx.Done():
			_ = transfer.Close()
			return nil, errors.New("dns: migration AXFR timed out")
		case envelope, ok := <-envelopes:
			if !ok {
				if err := validateBINDAXFR(zoneName, records); err != nil {
					return nil, err
				}
				return records, nil
			}
			if envelope == nil || envelope.Error != nil {
				_ = transfer.Close()
				return nil, errors.New("dns: migration AXFR response failed")
			}
			for _, record := range envelope.RR {
				if record == nil {
					_ = transfer.Close()
					return nil, errors.New("dns: migration AXFR contains an invalid record")
				}
				records = append(records, record)
				bytes += len(record.String())
				if len(records) > maxSecondaryTransferRecords || bytes > maxSecondaryTransferBytes {
					_ = transfer.Close()
					return nil, errors.New("dns: migration AXFR exceeds transfer limits")
				}
			}
		}
	}
}

func validBINDTargetAddresses(addresses []net.IP, allowPrivate bool) bool {
	if len(addresses) == 0 {
		return false
	}
	private, public := false, false
	for _, ip := range addresses {
		address, ok := netip.AddrFromSlice(ip)
		if !ok {
			return false
		}
		address = address.Unmap()
		address = effectiveBINDTargetAddress(address)
		if !address.IsValid() || !address.IsGlobalUnicast() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
			return false
		}
		if isBINDMetadataAddress(address) || address.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(address) {
			return false
		}
		if address.IsPrivate() {
			if !allowPrivate {
				return false
			}
			private = true
			continue
		}
		if !isPublicBINDAddress(address) {
			return false
		}
		public = true
	}
	return !private || !public
}

var bindWellKnownNAT64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func effectiveBINDTargetAddress(address netip.Addr) netip.Addr {
	if !bindWellKnownNAT64Prefix.Contains(address) {
		return address
	}
	bytes := address.As16()
	var ipv4 [4]byte
	copy(ipv4[:], bytes[12:])
	return netip.AddrFrom4(ipv4)
}

// isPublicBINDAddress follows IANA special-purpose reachability, using the
// most-specific entry so globally reachable exceptions remain usable.
func isPublicBINDAddress(address netip.Addr) bool {
	return netaddr.IsGloballyReachable(address)
}

func isBINDMetadataAddress(address netip.Addr) bool {
	for _, value := range []string{
		"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "fd00:ec2::254",
	} {
		if address == netip.MustParseAddr(value) {
			return true
		}
	}
	return false
}

func validBINDZoneName(name string) bool {
	_, ok := mdns.IsDomainName(name)
	return ok && !strings.ContainsAny(name, " \t\r\n")
}

func validateBINDAXFR(zoneName string, records []mdns.RR) error {
	if len(records) < 3 {
		return errors.New("dns: migration AXFR is incomplete")
	}
	soa, ok := records[0].(*mdns.SOA)
	if !ok {
		return errors.New("dns: migration AXFR does not begin with its zone SOA")
	}
	if _, err := applyAXFR(Zone{Name: zoneName}, records, soa); err != nil {
		return errors.New("dns: migration AXFR failed zone validation")
	}
	return nil
}
