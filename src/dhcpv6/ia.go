package dhcpv6

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	OptionIANA      uint16 = 3
	OptionIAAddress uint16 = 5
)

// IdentityAssociation carries the IAID, renewal timers, and options for one
// non-temporary address association (RFC 8415 section 21.4).
type IdentityAssociation struct {
	IAID    uint32
	T1      uint32
	T2      uint32
	Options []Option
}

// ParseIdentityAssociation decodes an IA_NA option body. Client-provided
// T1/T2 values are retained because RFC 8415 requires servers to ignore them.
func ParseIdentityAssociation(data []byte) (IdentityAssociation, error) {
	if len(data) < 12 || len(data) > 0xffff {
		return IdentityAssociation{}, fmt.Errorf("%w: IA_NA option length is outside the 12..65535 byte range", ErrMalformedPacket)
	}
	options, err := parseOptions(data[12:])
	if err != nil {
		return IdentityAssociation{}, err
	}
	return IdentityAssociation{
		IAID:    binary.BigEndian.Uint32(data[:4]),
		T1:      binary.BigEndian.Uint32(data[4:8]),
		T2:      binary.BigEndian.Uint32(data[8:12]),
		Options: options,
	}, nil
}

// MarshalIdentityAssociation encodes an IA_NA option body and its nested TLVs.
func MarshalIdentityAssociation(association IdentityAssociation) ([]byte, error) {
	options, err := marshalOptions(association.Options)
	if err != nil {
		return nil, err
	}
	if len(options) > 0xffff-12 {
		return nil, fmt.Errorf("%w: IA_NA option exceeds the 16-bit length field", ErrMalformedPacket)
	}
	data := make([]byte, 12, 12+len(options))
	binary.BigEndian.PutUint32(data[:4], association.IAID)
	binary.BigEndian.PutUint32(data[4:8], association.T1)
	binary.BigEndian.PutUint32(data[8:12], association.T2)
	return append(data, options...), nil
}

// IAAddress carries an IPv6 address, preferred and valid lifetimes, and
// address-specific nested options (RFC 8415 section 21.6).
type IAAddress struct {
	Address           netip.Addr
	PreferredLifetime uint32
	ValidLifetime     uint32
	Options           []Option
}

// ParseIAAddress decodes an IAADDR option body without applying server policy
// to client-supplied address or lifetime values.
func ParseIAAddress(data []byte) (IAAddress, error) {
	if len(data) < 24 || len(data) > 0xffff {
		return IAAddress{}, fmt.Errorf("%w: IAADDR option length is outside the 24..65535 byte range", ErrMalformedPacket)
	}
	var addressBytes [16]byte
	copy(addressBytes[:], data[:16])
	options, err := parseOptions(data[24:])
	if err != nil {
		return IAAddress{}, err
	}
	return IAAddress{
		Address:           netip.AddrFrom16(addressBytes),
		PreferredLifetime: binary.BigEndian.Uint32(data[16:20]),
		ValidLifetime:     binary.BigEndian.Uint32(data[20:24]),
		Options:           options,
	}, nil
}

// MarshalIAAddress encodes an IAADDR option body and its nested TLVs.
func MarshalIAAddress(assignment IAAddress) ([]byte, error) {
	if !assignment.Address.IsValid() || !assignment.Address.Is6() || assignment.Address.Is4In6() {
		return nil, fmt.Errorf("%w: IAADDR must contain an IPv6 address", ErrMalformedPacket)
	}
	options, err := marshalOptions(assignment.Options)
	if err != nil {
		return nil, err
	}
	if len(options) > 0xffff-24 {
		return nil, fmt.Errorf("%w: IAADDR option exceeds the 16-bit length field", ErrMalformedPacket)
	}
	data := make([]byte, 24, 24+len(options))
	address := assignment.Address.As16()
	copy(data[:16], address[:])
	binary.BigEndian.PutUint32(data[16:20], assignment.PreferredLifetime)
	binary.BigEndian.PutUint32(data[20:24], assignment.ValidLifetime)
	return append(data, options...), nil
}

func marshalOptions(options []Option) ([]byte, error) {
	var encoded []byte
	for _, option := range options {
		if len(option.Data) > 0xffff {
			return nil, fmt.Errorf("%w: option %d exceeds the 16-bit length field", ErrMalformedPacket, option.Code)
		}
		if len(encoded)+4+len(option.Data) > MaxUDPPayload {
			return nil, fmt.Errorf("%w: nested options exceed the UDP payload limit", ErrMalformedPacket)
		}
		var header [4]byte
		binary.BigEndian.PutUint16(header[:2], option.Code)
		binary.BigEndian.PutUint16(header[2:], uint16(len(option.Data)))
		encoded = append(encoded, header[:]...)
		encoded = append(encoded, option.Data...)
	}
	return encoded, nil
}
