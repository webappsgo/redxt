package dhcpv6

import (
	"encoding/binary"
	"fmt"
)

const (
	OptionUserClass              uint16 = 15
	OptionClientArchitectureType uint16 = 61
)

// HasIPXEUserClass reports whether RFC 8415 option 15 contains the iPXE
// class identifier. Each class is a 16-bit length followed by opaque data.
func HasIPXEUserClass(options []Option) (bool, error) {
	var data []byte
	present := false
	for _, option := range options {
		if option.Code != OptionUserClass {
			continue
		}
		if present {
			return false, fmt.Errorf("%w: duplicate user-class option", ErrMalformedPacket)
		}
		present = true
		data = option.Data
	}
	if !present {
		return false, nil
	}
	if len(data) == 0 {
		return false, fmt.Errorf("%w: user-class option must contain at least one class", ErrMalformedPacket)
	}
	hasIPXE := false
	for len(data) > 0 {
		if len(data) < 2 {
			return false, fmt.Errorf("%w: truncated user-class length", ErrMalformedPacket)
		}
		length := int(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
		if length > len(data) {
			return false, fmt.Errorf("%w: user-class entry has invalid length", ErrMalformedPacket)
		}
		if string(data[:length]) == "iPXE" {
			hasIPXE = true
		}
		data = data[length:]
	}
	return hasIPXE, nil
}

// PXEArchitectureTypes reads the RFC 5970 Client Architecture Type option.
// It preserves client preference order and rejects duplicate or malformed options.
func PXEArchitectureTypes(options []Option) ([]uint16, bool, error) {
	var data []byte
	present := false
	for _, option := range options {
		if option.Code != OptionClientArchitectureType {
			continue
		}
		if present {
			return nil, true, fmt.Errorf("%w: duplicate client architecture option", ErrMalformedPacket)
		}
		present = true
		data = option.Data
	}
	if !present {
		return nil, false, nil
	}
	if len(data) == 0 || len(data)%2 != 0 {
		return nil, true, fmt.Errorf("%w: PXE architecture list must contain one or more 16-bit values", ErrMalformedPacket)
	}
	architectures := make([]uint16, len(data)/2)
	for index := range architectures {
		architectures[index] = binary.BigEndian.Uint16(data[index*2 : index*2+2])
	}
	return architectures, true, nil
}
