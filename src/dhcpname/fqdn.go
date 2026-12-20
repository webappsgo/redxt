// Package dhcpname decodes client FQDN options used by DHCPv4 and DHCPv6.
package dhcpname

import (
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

const (
	DHCPv4FQDNOption uint16 = 81
	DHCPv6FQDNOption uint16 = 39

	FlagNoUpdates byte = 0x08
	FlagEncoding  byte = 0x04
	FlagOverride  byte = 0x02
	FlagServer    byte = 0x01

	DHCPv6FlagNoUpdates byte = 0x04
	DHCPv6FlagOverride  byte = 0x02
	DHCPv6FlagServer    byte = 0x01
)

var ErrMalformedFQDN = errors.New("dhcpname: malformed client FQDN option")

// ClientFQDN contains the validated name and client update preferences.
// Name is lowercase ASCII with a trailing dot only when the option carried
// a fully qualified name. Empty Name asks the server to choose a name.
type ClientFQDN struct {
	Flags  byte
	RCODE1 byte
	RCODE2 byte
	Name   string
}

// ParseDHCPv4FQDN parses RFC 4702 option 81. The deprecated ASCII encoding
// is accepted for interoperability; compressed DNS names are rejected.
func ParseDHCPv4FQDN(data []byte) (ClientFQDN, error) {
	if len(data) < 3 {
		return ClientFQDN{}, fmt.Errorf("%w: DHCPv4 option is shorter than three octets", ErrMalformedFQDN)
	}
	name, err := parseName(data[3:], data[0]&FlagEncoding != 0)
	if err != nil {
		return ClientFQDN{}, err
	}
	if data[0]&FlagNoUpdates != 0 && data[0]&FlagServer != 0 {
		return ClientFQDN{}, fmt.Errorf("%w: N and S flags cannot both be set", ErrMalformedFQDN)
	}
	return ClientFQDN{Flags: data[0], RCODE1: data[1], RCODE2: data[2], Name: name}, nil
}

// ParseDHCPv6FQDN parses RFC 4704 option 39. Its domain-name field uses
// uncompressed DNS wire format and may contain a partial name.
func ParseDHCPv6FQDN(data []byte) (ClientFQDN, error) {
	if len(data) < 1 {
		return ClientFQDN{}, fmt.Errorf("%w: DHCPv6 option is empty", ErrMalformedFQDN)
	}
	name, err := parseName(data[1:], true)
	if err != nil {
		return ClientFQDN{}, err
	}
	if data[0]&DHCPv6FlagNoUpdates != 0 && data[0]&DHCPv6FlagServer != 0 {
		return ClientFQDN{}, fmt.Errorf("%w: N and S flags cannot both be set", ErrMalformedFQDN)
	}
	return ClientFQDN{Flags: data[0], Name: name}, nil
}

// ParseDHCPv4HostName validates RFC 2132 option 12 as a host label or FQDN.
func ParseDHCPv4HostName(data []byte) (string, error) {
	if len(data) == 0 || len(data) > 255 {
		return "", fmt.Errorf("%w: DHCPv4 host-name length is invalid", ErrMalformedFQDN)
	}
	name, err := parseASCIIName(data)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(name, "."), nil
}

// NormalizeHostname validates and canonicalizes a stored hostname.
func NormalizeHostname(value string) (string, error) {
	if len(value) > 255 || strings.TrimSpace(value) != value {
		return "", fmt.Errorf("%w: hostname length or whitespace is invalid", ErrMalformedFQDN)
	}
	if value == "" {
		return "", nil
	}
	return ParseDHCPv4HostName([]byte(value))
}

// MarshalDHCPv4FQDN constructs RFC 4702 option 81 using the client's
// selected encoding and the response flags supplied by the caller.
func MarshalDHCPv4FQDN(fqdn ClientFQDN) ([]byte, error) {
	name, err := encodeName(fqdn.Name, fqdn.Flags&FlagEncoding != 0)
	if err != nil {
		return nil, err
	}
	return append([]byte{fqdn.Flags, fqdn.RCODE1, fqdn.RCODE2}, name...), nil
}

// MarshalDHCPv6FQDN constructs RFC 4704 option 39 in DNS wire format.
func MarshalDHCPv6FQDN(fqdn ClientFQDN) ([]byte, error) {
	name, err := encodeName(fqdn.Name, true)
	if err != nil {
		return nil, err
	}
	return append([]byte{fqdn.Flags}, name...), nil
}

func parseName(data []byte, wireEncoding bool) (string, error) {
	if len(data) == 0 {
		return "", nil
	}
	if !wireEncoding {
		return parseASCIIName(data)
	}
	labels := make([]string, 0, 4)
	for offset := 0; offset < len(data); {
		length := int(data[offset])
		offset++
		if length == 0 {
			if offset != len(data) {
				return "", fmt.Errorf("%w: data follows the root label", ErrMalformedFQDN)
			}
			return canonicalName(labels, true)
		}
		if length > 63 || length > len(data)-offset {
			return "", fmt.Errorf("%w: invalid or truncated DNS label", ErrMalformedFQDN)
		}
		label := string(data[offset : offset+length])
		offset += length
		if !validLabelBytes(label) {
			return "", fmt.Errorf("%w: DNS label contains unsupported bytes", ErrMalformedFQDN)
		}
		labels = append(labels, label)
		if len(labels) > 127 {
			return "", fmt.Errorf("%w: DNS name has too many labels", ErrMalformedFQDN)
		}
	}
	return canonicalName(labels, false)
}

func parseASCIIName(data []byte) (string, error) {
	value := string(data)
	if strings.IndexByte(value, 0) >= 0 {
		return "", fmt.Errorf("%w: deprecated ASCII name contains a NUL byte", ErrMalformedFQDN)
	}
	fullyQualified := strings.HasSuffix(value, ".")
	if fullyQualified {
		value = strings.TrimSuffix(value, ".")
	}
	if value == "" {
		return "", nil
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if !validLabelBytes(label) {
			return "", fmt.Errorf("%w: deprecated ASCII name contains an invalid label", ErrMalformedFQDN)
		}
	}
	return canonicalName(labels, fullyQualified)
}

func canonicalName(labels []string, fullyQualified bool) (string, error) {
	if len(labels) == 0 {
		return "", nil
	}
	joined := strings.Join(labels, ".")
	name, err := idna.Lookup.ToASCII(joined)
	_, valid := dns.IsDomainName(dns.Fqdn(name))
	if err != nil || len(name) > 253 || !valid {
		return "", fmt.Errorf("%w: invalid DNS name", ErrMalformedFQDN)
	}
	name = strings.ToLower(name)
	if fullyQualified {
		name += "."
	}
	return name, nil
}

func encodeName(name string, wireEncoding bool) ([]byte, error) {
	fullyQualified := strings.HasSuffix(name, ".")
	if fullyQualified {
		name = strings.TrimSuffix(name, ".")
	}
	if name == "" {
		return nil, nil
	}
	labels := strings.Split(name, ".")
	canonical, err := canonicalName(labels, fullyQualified)
	want := strings.ToLower(name)
	if fullyQualified {
		want += "."
	}
	if err != nil || canonical != want {
		return nil, fmt.Errorf("%w: response DNS name is invalid", ErrMalformedFQDN)
	}
	if !wireEncoding {
		return []byte(name), nil
	}
	var encoded []byte
	for _, label := range labels {
		if len(label) > 63 {
			return nil, fmt.Errorf("%w: response DNS label is too long", ErrMalformedFQDN)
		}
		encoded = append(encoded, byte(len(label)))
		encoded = append(encoded, label...)
	}
	if fullyQualified {
		encoded = append(encoded, 0)
	}
	if len(encoded) > 254 {
		return nil, fmt.Errorf("%w: response DNS name is too long", ErrMalformedFQDN)
	}
	return encoded, nil
}

func validLabelBytes(label string) bool {
	if label == "" || len(label) > 63 || label == "." || label == ".." {
		return false
	}
	for _, char := range label {
		if char < 0x21 || char > 0x7e || char == '.' || char == '\\' {
			return false
		}
	}
	return true
}
