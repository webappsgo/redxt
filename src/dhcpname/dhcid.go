package dhcpname

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	DHCIDIdentifierHardware uint16 = 0
	DHCIDIdentifierClientID uint16 = 1
	DHCIDIdentifierDUID     uint16 = 2
	DHCIDDigestSHA256       byte   = 1
	DHCIDResourceRecordType uint16 = 49
)

// DHCID builds RFC 4701 RDATA from an identifier and an absolute DNS name.
// The identifier type determines which client identity bytes are supplied.
func DHCID(identifierType uint16, identifier []byte, fqdn string) ([]byte, error) {
	if identifierType > DHCIDIdentifierDUID || len(identifier) == 0 {
		return nil, fmt.Errorf("dhcpname: invalid DHCID identifier")
	}
	if fqdn == "" || !strings.HasSuffix(fqdn, ".") {
		return nil, fmt.Errorf("dhcpname: DHCID name must be fully qualified")
	}
	wireName, err := encodeName(strings.ToLower(fqdn), true)
	if err != nil || len(wireName) == 0 {
		return nil, fmt.Errorf("dhcpname: invalid DHCID name")
	}
	input := make([]byte, 0, len(identifier)+len(wireName))
	input = append(input, identifier...)
	input = append(input, wireName...)
	digest := sha256.Sum256(input)
	rdata := make([]byte, 3, 3+len(digest))
	binary.BigEndian.PutUint16(rdata[:2], identifierType)
	rdata[2] = DHCIDDigestSHA256
	rdata = append(rdata, digest[:]...)
	return rdata, nil
}

// DHCIDPresentation returns the RFC 4701 base64 master-file form.
func DHCIDPresentation(identifierType uint16, identifier []byte, fqdn string) (string, error) {
	rdata, err := DHCID(identifierType, identifier, fqdn)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(rdata), nil
}

// DHCIDForLeaseIdentity maps the project's canonical DHCP lease identity to
// the RFC 4701 identifier type and builds its DHCID RDATA.
func DHCIDForLeaseIdentity(clientIdentifier, fqdn string) ([]byte, error) {
	parts := strings.Split(clientIdentifier, ":")
	switch {
	case len(parts) == 2 && parts[0] == "cid":
		identifier, err := decodeCanonicalHex(parts[1], 1, 255)
		if err != nil {
			return nil, fmt.Errorf("dhcpname: invalid DHCPv4 client identifier: %w", err)
		}
		if len(identifier) > 0 && identifier[0] == 255 {
			if len(identifier) < 8 || len(identifier) > 133 {
				return nil, fmt.Errorf("dhcpname: invalid RFC 4361 DHCPv4 client identifier")
			}
			return DHCID(DHCIDIdentifierDUID, identifier[5:], fqdn)
		}
		return DHCID(DHCIDIdentifierClientID, identifier, fqdn)
	case len(parts) == 3 && parts[0] == "hw":
		hardwareType, err := decodeCanonicalHex(parts[1], 1, 1)
		if err != nil {
			return nil, fmt.Errorf("dhcpname: invalid DHCPv4 hardware type: %w", err)
		}
		hardwareAddress, err := decodeCanonicalHex(parts[2], 1, 16)
		if err != nil {
			return nil, fmt.Errorf("dhcpname: invalid DHCPv4 hardware address: %w", err)
		}
		identifier := append(hardwareType, hardwareAddress...)
		return DHCID(DHCIDIdentifierHardware, identifier, fqdn)
	case len(parts) == 4 && parts[0] == "duid" && parts[2] == "iaid" && len(parts[3]) == 8:
		duid, err := decodeCanonicalHex(parts[1], 3, 128)
		if err != nil {
			return nil, fmt.Errorf("dhcpname: invalid DHCPv6 DUID: %w", err)
		}
		if _, err := decodeCanonicalHex(parts[3], 4, 4); err != nil {
			return nil, fmt.Errorf("dhcpname: invalid DHCPv6 IAID: %w", err)
		}
		return DHCID(DHCIDIdentifierDUID, duid, fqdn)
	default:
		return nil, fmt.Errorf("dhcpname: unsupported canonical DHCP lease identity")
	}
}

func decodeCanonicalHex(value string, minBytes, maxBytes int) ([]byte, error) {
	if len(value)%2 != 0 || len(value) < minBytes*2 || len(value) > maxBytes*2 || strings.ToLower(value) != value {
		return nil, fmt.Errorf("invalid hexadecimal length or case")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}
