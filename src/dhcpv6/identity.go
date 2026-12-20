package dhcpv6

import (
	"encoding/hex"
	"fmt"
)

const (
	MinDUIDLength = 3
	MaxDUIDLength = 128
)

// DUID returns one required client or server DUID option without interpreting
// its opaque bytes, as required by RFC 8415 section 11.
func (packet Packet) DUID(optionCode uint16) ([]byte, error) {
	if optionCode != OptionClientID && optionCode != OptionServerID {
		return nil, fmt.Errorf("%w: option %d is not a DUID option", ErrMalformedPacket, optionCode)
	}
	var result []byte
	for _, option := range packet.Options {
		if option.Code != optionCode {
			continue
		}
		if result != nil {
			return nil, fmt.Errorf("%w: duplicate DUID option %d", ErrMalformedPacket, optionCode)
		}
		if len(option.Data) < MinDUIDLength || len(option.Data) > MaxDUIDLength {
			return nil, fmt.Errorf("%w: DUID length must be between %d and %d bytes", ErrMalformedPacket, MinDUIDLength, MaxDUIDLength)
		}
		result = append([]byte(nil), option.Data...)
	}
	if result == nil {
		return nil, fmt.Errorf("%w: required DUID option %d is missing", ErrMalformedPacket, optionCode)
	}
	return result, nil
}

// ClientIdentifier returns a stable, printable reservation and lease key for
// one opaque DUID and IA_NA IAID pair.
func (association IdentityAssociation) ClientIdentifier(duid []byte) (string, error) {
	if len(duid) < MinDUIDLength || len(duid) > MaxDUIDLength {
		return "", fmt.Errorf("%w: DUID length must be between %d and %d bytes", ErrMalformedPacket, MinDUIDLength, MaxDUIDLength)
	}
	return "duid:" + hex.EncodeToString(duid) + ":iaid:" + fmt.Sprintf("%08x", association.IAID), nil
}
