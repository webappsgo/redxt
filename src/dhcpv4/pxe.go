package dhcpv4

import (
	"encoding/binary"
	"fmt"
)

const (
	OptionUserClass                byte = 77
	OptionClientSystemArchitecture byte = 93
)

// HasIPXEUserClass reports whether RFC 3004 option 77 contains the iPXE
// user-class identifier. Each class is encoded as a one-octet length and an
// opaque value; malformed sequences are rejected.
func HasIPXEUserClass(options map[byte][]byte) (bool, error) {
	data, exists := options[OptionUserClass]
	if !exists {
		return false, nil
	}
	if len(data) == 0 {
		return false, fmt.Errorf("%w: DHCP user-class option must contain at least one class", ErrMalformedPacket)
	}
	hasIPXE := false
	for len(data) > 0 {
		length := int(data[0])
		data = data[1:]
		if length == 0 || length > len(data) {
			return false, fmt.Errorf("%w: DHCP user-class entry has invalid length", ErrMalformedPacket)
		}
		if string(data[:length]) == "iPXE" {
			hasIPXE = true
		}
		data = data[length:]
	}
	return hasIPXE, nil
}

// PXEArchitectureTypes reads the RFC 4578 Client System Architecture option.
// The second result distinguishes a non-PXE request from a malformed option.
func PXEArchitectureTypes(options map[byte][]byte) ([]uint16, bool, error) {
	data, exists := options[OptionClientSystemArchitecture]
	if !exists {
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
