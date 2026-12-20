// Package dhcpv4 implements DHCPv4 packet framing and option decoding.
package dhcpv4

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
)

const (
	FixedHeaderSize = 236
	CookieSize      = 4
	OptionsOffset   = FixedHeaderSize + CookieSize
	MinPacketSize   = OptionsOffset + 1
	maxPacketSize   = 65507

	OptionSubnetMask         byte = 1
	OptionHostName           byte = 12
	OptionPad                byte = 0
	OptionRequestedAddress   byte = 50
	OptionIPAddressLeaseTime byte = 51
	OptionOverload           byte = 52
	OptionMessageType        byte = 53
	OptionServerIdentifier   byte = 54
	OptionMessage            byte = 56
	OptionClientID           byte = 61
	OptionBootfileName       byte = 67
	OptionClientFQDN         byte = 81
	OptionEnd                byte = 255
	OverloadFile             byte = 1
	OverloadSName            byte = 2
	MessageDiscover          byte = 1
	MessageOffer             byte = 2
	MessageRequest           byte = 3
	MessageDecline           byte = 4
	MessageAck               byte = 5
	MessageNak               byte = 6
	MessageRelease           byte = 7
	MessageInform            byte = 8
)

const MaxClientIdentifierLength = 4 + 2*255

var cookie = [CookieSize]byte{99, 130, 83, 99}

var ErrMalformedPacket = errors.New("dhcpv4: malformed packet")

// Packet is the BOOTP header and its decoded DHCP options.
type Packet struct {
	Op      byte
	HType   byte
	HLen    byte
	Hops    byte
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  net.IP
	YIAddr  net.IP
	SIAddr  net.IP
	GIAddr  net.IP
	CHAddr  []byte
	SName   []byte
	File    []byte
	Options map[byte][]byte
}

// ParsePacket parses a DHCPv4 packet, including RFC 3396 option concatenation
// and RFC 2132 overloaded file and server-name option areas.
func ParsePacket(data []byte) (Packet, error) {
	if len(data) < MinPacketSize || len(data) > maxPacketSize {
		return Packet{}, fmt.Errorf("%w: packet length %d", ErrMalformedPacket, len(data))
	}
	if !bytes.Equal(data[FixedHeaderSize:OptionsOffset], cookie[:]) {
		return Packet{}, fmt.Errorf("%w: invalid DHCP magic cookie", ErrMalformedPacket)
	}
	p := Packet{
		Op: data[0], HType: data[1], HLen: data[2], Hops: data[3],
		XID: binary.BigEndian.Uint32(data[4:8]), Secs: binary.BigEndian.Uint16(data[8:10]),
		Flags: binary.BigEndian.Uint16(data[10:12]), CIAddr: cloneIPv4(data[12:16]),
		YIAddr: cloneIPv4(data[16:20]), SIAddr: cloneIPv4(data[20:24]), GIAddr: cloneIPv4(data[24:28]),
		CHAddr: append([]byte(nil), data[28:44]...), SName: append([]byte(nil), data[44:108]...),
		File: append([]byte(nil), data[108:236]...), Options: make(map[byte][]byte),
	}
	if int(p.HLen) > len(p.CHAddr) {
		return Packet{}, fmt.Errorf("%w: hardware address length %d", ErrMalformedPacket, p.HLen)
	}
	overload, err := parseOptions(data[OptionsOffset:], p.Options)
	if err != nil {
		return Packet{}, err
	}
	if len(p.Options[OptionOverload]) > 1 {
		return Packet{}, fmt.Errorf("%w: duplicate option overload", ErrMalformedPacket)
	}
	if overload&OverloadFile != 0 {
		if nestedOverload, err := parseOptions(p.File, p.Options); err != nil || nestedOverload != 0 {
			return Packet{}, fmt.Errorf("%w: overloaded file options: %v", ErrMalformedPacket, err)
		}
	}
	if overload&OverloadSName != 0 {
		if nestedOverload, err := parseOptions(p.SName, p.Options); err != nil || nestedOverload != 0 {
			return Packet{}, fmt.Errorf("%w: overloaded sname options: %v", ErrMalformedPacket, err)
		}
	}
	return p, nil
}

// MessageType returns the RFC 2132 DHCP message-type option.
func (p Packet) MessageType() (byte, error) {
	value, ok := p.Options[OptionMessageType]
	if !ok || len(value) != 1 {
		return 0, fmt.Errorf("%w: DHCP message-type option must contain one byte", ErrMalformedPacket)
	}
	return value[0], nil
}

// ClientIdentifier returns a printable, lossless representation of option 61.
// When the client omits option 61, it uses the BOOTP hardware type and address.
func (p Packet) ClientIdentifier() (string, error) {
	if identifier, ok := p.Options[OptionClientID]; ok {
		if len(identifier) == 0 || len(identifier) > 255 {
			return "", fmt.Errorf("%w: client identifier length must be between 1 and 255", ErrMalformedPacket)
		}
		return "cid:" + hex.EncodeToString(identifier), nil
	}
	if p.HLen == 0 || int(p.HLen) > len(p.CHAddr) || int(p.HLen) > 16 {
		return "", fmt.Errorf("%w: client hardware address is unavailable", ErrMalformedPacket)
	}
	return fmt.Sprintf("hw:%02x:%s", p.HType, hex.EncodeToString(p.CHAddr[:p.HLen])), nil
}

// MarshalPacket encodes a DHCP packet and splits long options into RFC 3396
// fragments while preserving their reconstructed value.
func MarshalPacket(p Packet) ([]byte, error) {
	if p.Op != 1 && p.Op != 2 {
		return nil, fmt.Errorf("dhcpv4: invalid BOOTP operation %d", p.Op)
	}
	if p.HLen > 16 || len(p.CHAddr) > 16 || int(p.HLen) > len(p.CHAddr) {
		return nil, errors.New("dhcpv4: invalid hardware address length")
	}
	data := make([]byte, OptionsOffset)
	data[0], data[1], data[2], data[3] = p.Op, p.HType, p.HLen, p.Hops
	binary.BigEndian.PutUint32(data[4:8], p.XID)
	binary.BigEndian.PutUint16(data[8:10], p.Secs)
	binary.BigEndian.PutUint16(data[10:12], p.Flags)
	for _, field := range []struct {
		dst  []byte
		addr net.IP
	}{{data[12:16], p.CIAddr}, {data[16:20], p.YIAddr}, {data[20:24], p.SIAddr}, {data[24:28], p.GIAddr}} {
		if len(field.addr) == 0 {
			continue
		}
		ip := field.addr.To4()
		if ip == nil {
			return nil, errors.New("dhcpv4: BOOTP address fields must be IPv4")
		}
		copy(field.dst, ip)
	}
	copy(data[28:44], p.CHAddr)
	if len(p.SName) > 64 || len(p.File) > 128 {
		return nil, errors.New("dhcpv4: BOOTP sname or file field is too long")
	}
	copy(data[44:108], p.SName)
	copy(data[108:236], p.File)
	copy(data[FixedHeaderSize:OptionsOffset], cookie[:])
	options := make([]int, 0, len(p.Options))
	for code := range p.Options {
		if code == OptionPad || code == OptionEnd || code == OptionOverload {
			return nil, fmt.Errorf("dhcpv4: option %d cannot be marshaled in the main option area", code)
		}
		options = append(options, int(code))
	}
	sort.Slice(options, func(i, j int) bool {
		if options[i] == int(OptionRelayAgentInformation) {
			return false
		}
		if options[j] == int(OptionRelayAgentInformation) {
			return true
		}
		return options[i] < options[j]
	})
	for _, rawCode := range options {
		code := byte(rawCode)
		value := p.Options[code]
		if len(value) == 0 {
			data = append(data, code, 0)
			continue
		}
		for len(value) > 0 {
			length := len(value)
			if length > 255 {
				length = 255
			}
			data = append(data, code, byte(length))
			data = append(data, value[:length]...)
			value = value[length:]
		}
	}
	data = append(data, OptionEnd)
	if len(data) > maxPacketSize {
		return nil, errors.New("dhcpv4: encoded packet exceeds the UDP payload limit")
	}
	return data, nil
}

func parseOptions(data []byte, destination map[byte][]byte) (byte, error) {
	var overload byte
	for offset := 0; offset < len(data); {
		code := data[offset]
		offset++
		switch code {
		case OptionPad:
			continue
		case OptionEnd:
			return overload, nil
		}
		if offset >= len(data) {
			return 0, fmt.Errorf("%w: option %d has no length", ErrMalformedPacket, code)
		}
		length := int(data[offset])
		offset++
		if length > len(data)-offset {
			return 0, fmt.Errorf("%w: option %d exceeds its option area", ErrMalformedPacket, code)
		}
		value := data[offset : offset+length]
		offset += length
		destination[code] = append(destination[code], value...)
		if code == OptionOverload {
			if len(value) != 1 || value[0]&^byte(OverloadFile|OverloadSName) != 0 || value[0] == 0 {
				return 0, fmt.Errorf("%w: invalid option overload", ErrMalformedPacket)
			}
			overload = value[0]
		}
	}
	return 0, fmt.Errorf("%w: option area has no end marker", ErrMalformedPacket)
}

func cloneIPv4(value []byte) net.IP {
	return append(net.IP(nil), value...)
}
