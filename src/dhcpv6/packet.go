// Package dhcpv6 implements DHCPv6 message framing and option encoding.
package dhcpv6

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	ClientHeaderSize = 4
	RelayHeaderSize  = 34
	MaxUDPPayload    = 65527
	MaxHopCount      = 8

	OptionClientID    uint16 = 1
	OptionServerID    uint16 = 2
	OptionRelayMsg    uint16 = 9
	OptionInterfaceID uint16 = 18
	OptionBootfileURL uint16 = 59
	OptionRequest     uint16 = 6
	OptionClientFQDN  uint16 = 39

	MessageSolicit      byte = 1
	MessageAdvertise    byte = 2
	MessageRequest      byte = 3
	MessageConfirm      byte = 4
	MessageRenew        byte = 5
	MessageRebind       byte = 6
	MessageReply        byte = 7
	MessageRelease      byte = 8
	MessageDecline      byte = 9
	MessageReconfigure  byte = 10
	MessageInformation  byte = 11
	MessageRelayForward byte = 12
	MessageRelayReply   byte = 13
)

var ErrMalformedPacket = errors.New("dhcpv6: malformed packet")

// Option is one DHCPv6 option. Option order and duplicates are preserved.
type Option struct {
	Code uint16
	Data []byte
}

// Packet represents either a client/server message or a relay message.
// TransactionID is used by client/server message types. Relay fields are
// used only by RELAY-FORW and RELAY-REPL messages.
type Packet struct {
	MessageType   byte
	TransactionID uint32
	HopCount      byte
	LinkAddress   netip.Addr
	PeerAddress   netip.Addr
	Options       []Option
}

// ParsePacket parses the fixed header and complete option sequence of one
// DHCPv6 message as defined by RFC 8415 sections 8, 9, and 21.
func ParsePacket(data []byte) (Packet, error) {
	if len(data) == 0 || len(data) > MaxUDPPayload {
		return Packet{}, fmt.Errorf("%w: packet length %d", ErrMalformedPacket, len(data))
	}
	packet := Packet{MessageType: data[0]}
	headerSize := ClientHeaderSize
	if isRelayMessage(packet.MessageType) {
		headerSize = RelayHeaderSize
		if len(data) < headerSize {
			return Packet{}, fmt.Errorf("%w: relay header is truncated", ErrMalformedPacket)
		}
		packet.HopCount = data[1]
		if packet.HopCount > MaxHopCount {
			return Packet{}, fmt.Errorf("%w: relay hop count exceeds %d", ErrMalformedPacket, MaxHopCount)
		}
		packet.LinkAddress = netip.AddrFrom16([16]byte(data[2:18]))
		packet.PeerAddress = netip.AddrFrom16([16]byte(data[18:34]))
	} else {
		if len(data) < headerSize {
			return Packet{}, fmt.Errorf("%w: client/server header is truncated", ErrMalformedPacket)
		}
		packet.TransactionID = uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	}
	options, err := parseOptions(data[headerSize:])
	if err != nil {
		return Packet{}, err
	}
	packet.Options = options
	if isRelayMessage(packet.MessageType) {
		relayMessages := 0
		interfaceIDs := 0
		for _, option := range packet.Options {
			if option.Code == OptionRelayMsg {
				relayMessages++
				if len(option.Data) < ClientHeaderSize {
					return Packet{}, fmt.Errorf("%w: relay-message option is shorter than a DHCPv6 header", ErrMalformedPacket)
				}
			}
			if option.Code == OptionInterfaceID {
				interfaceIDs++
			}
		}
		if relayMessages != 1 {
			return Packet{}, fmt.Errorf("%w: relay message must contain exactly one relay-message option", ErrMalformedPacket)
		}
		if interfaceIDs > 1 {
			return Packet{}, fmt.Errorf("%w: relay message contains duplicate interface-id options", ErrMalformedPacket)
		}
	} else {
		for _, option := range packet.Options {
			if option.Code == OptionRelayMsg || option.Code == OptionInterfaceID {
				return Packet{}, fmt.Errorf("%w: relay-only option %d in a client/server message", ErrMalformedPacket, option.Code)
			}
		}
	}
	return packet, nil
}

// MarshalPacket encodes a client/server or relay message with network-order
// headers and 16-bit option code and length fields.
func MarshalPacket(packet Packet) ([]byte, error) {
	if packet.MessageType == 0 {
		return nil, fmt.Errorf("%w: message type is zero", ErrMalformedPacket)
	}
	headerSize := ClientHeaderSize
	if isRelayMessage(packet.MessageType) {
		headerSize = RelayHeaderSize
		if packet.HopCount > MaxHopCount {
			return nil, fmt.Errorf("%w: relay hop count exceeds %d", ErrMalformedPacket, MaxHopCount)
		}
		if !packet.LinkAddress.IsValid() || !packet.LinkAddress.Is6() || packet.LinkAddress.Is4In6() ||
			!packet.PeerAddress.IsValid() || !packet.PeerAddress.Is6() || packet.PeerAddress.Is4In6() {
			return nil, fmt.Errorf("%w: relay addresses must be IPv6", ErrMalformedPacket)
		}
	} else if packet.TransactionID > 0xffffff {
		return nil, fmt.Errorf("%w: transaction ID exceeds 24 bits", ErrMalformedPacket)
	}
	data := make([]byte, headerSize)
	data[0] = packet.MessageType
	if isRelayMessage(packet.MessageType) {
		data[1] = packet.HopCount
		linkAddress := packet.LinkAddress.As16()
		peerAddress := packet.PeerAddress.As16()
		copy(data[2:18], linkAddress[:])
		copy(data[18:34], peerAddress[:])
	} else {
		data[1] = byte(packet.TransactionID >> 16)
		data[2] = byte(packet.TransactionID >> 8)
		data[3] = byte(packet.TransactionID)
	}
	relayMessages := 0
	interfaceIDs := 0
	for _, option := range packet.Options {
		if len(option.Data) > 0xffff {
			return nil, fmt.Errorf("%w: option %d exceeds the 16-bit length field", ErrMalformedPacket, option.Code)
		}
		if isRelayMessage(packet.MessageType) && option.Code == OptionRelayMsg {
			relayMessages++
			if len(option.Data) < ClientHeaderSize {
				return nil, fmt.Errorf("%w: relay-message option is shorter than a DHCPv6 header", ErrMalformedPacket)
			}
		}
		if isRelayMessage(packet.MessageType) && option.Code == OptionInterfaceID {
			interfaceIDs++
		}
		if !isRelayMessage(packet.MessageType) && (option.Code == OptionRelayMsg || option.Code == OptionInterfaceID) {
			return nil, fmt.Errorf("%w: relay-only option %d in a client/server message", ErrMalformedPacket, option.Code)
		}
		if len(data)+4+len(option.Data) > MaxUDPPayload {
			return nil, fmt.Errorf("%w: encoded packet exceeds the UDP payload limit", ErrMalformedPacket)
		}
		optionHeader := make([]byte, 4)
		binary.BigEndian.PutUint16(optionHeader[:2], option.Code)
		binary.BigEndian.PutUint16(optionHeader[2:], uint16(len(option.Data)))
		data = append(data, optionHeader...)
		data = append(data, option.Data...)
	}
	if isRelayMessage(packet.MessageType) && relayMessages != 1 {
		return nil, fmt.Errorf("%w: relay message must contain exactly one relay-message option", ErrMalformedPacket)
	}
	if isRelayMessage(packet.MessageType) && interfaceIDs > 1 {
		return nil, fmt.Errorf("%w: relay message contains duplicate interface-id options", ErrMalformedPacket)
	}
	return data, nil
}

// UnwrapRelayForward removes each server-facing relay encapsulation while
// retaining the outer-to-inner relay path for response construction.
func UnwrapRelayForward(packet Packet) (Packet, []Packet, error) {
	chain := make([]Packet, 0)
	for packet.MessageType == MessageRelayForward {
		if len(chain) >= MaxHopCount {
			return Packet{}, nil, fmt.Errorf("%w: relay nesting exceeds %d", ErrMalformedPacket, MaxHopCount)
		}
		var relayMessage []byte
		for _, option := range packet.Options {
			if option.Code != OptionRelayMsg {
				continue
			}
			if relayMessage != nil {
				return Packet{}, nil, fmt.Errorf("%w: duplicate relay-message option", ErrMalformedPacket)
			}
			relayMessage = option.Data
		}
		if relayMessage == nil {
			return Packet{}, nil, fmt.Errorf("%w: relay message is missing", ErrMalformedPacket)
		}
		inner, err := ParsePacket(relayMessage)
		if err != nil {
			return Packet{}, nil, err
		}
		chain = append(chain, clonePacket(packet))
		packet = inner
	}
	if packet.MessageType == MessageRelayReply {
		return Packet{}, nil, fmt.Errorf("%w: relay-reply cannot contain a client request", ErrMalformedPacket)
	}
	return packet, chain, nil
}

// WrapRelayReply builds the reverse encapsulation path required for a server
// response to a relayed request. It copies Interface-ID from each matching
// Relay-forward layer and does not echo other relay-supplied options.
func WrapRelayReply(chain []Packet, response Packet) (Packet, error) {
	if len(chain) > MaxHopCount {
		return Packet{}, fmt.Errorf("%w: relay nesting exceeds %d", ErrMalformedPacket, MaxHopCount)
	}
	if response.MessageType == MessageRelayForward || response.MessageType == MessageRelayReply {
		return Packet{}, fmt.Errorf("%w: relay response must contain a client/server message", ErrMalformedPacket)
	}
	for index := len(chain) - 1; index >= 0; index-- {
		forward := chain[index]
		if forward.MessageType != MessageRelayForward || forward.HopCount > MaxHopCount {
			return Packet{}, fmt.Errorf("%w: invalid relay path", ErrMalformedPacket)
		}
		payload, err := MarshalPacket(response)
		if err != nil {
			return Packet{}, err
		}
		reply := Packet{
			MessageType: MessageRelayReply,
			HopCount:    forward.HopCount,
			LinkAddress: forward.LinkAddress,
			PeerAddress: forward.PeerAddress,
		}
		for _, option := range forward.Options {
			switch option.Code {
			case OptionRelayMsg:
				reply.Options = append(reply.Options, Option{Code: OptionRelayMsg, Data: payload})
			case OptionInterfaceID:
				reply.Options = append(reply.Options, Option{Code: OptionInterfaceID, Data: append([]byte(nil), option.Data...)})
			}
		}
		if !hasPacketOption(reply.Options, OptionRelayMsg) {
			return Packet{}, fmt.Errorf("%w: relay path has no relay-message option", ErrMalformedPacket)
		}
		response = reply
	}
	return response, nil
}

func hasPacketOption(options []Option, code uint16) bool {
	for _, option := range options {
		if option.Code == code {
			return true
		}
	}
	return false
}

func parseOptions(data []byte) ([]Option, error) {
	options := make([]Option, 0)
	for offset := 0; offset < len(data); {
		if len(data)-offset < 4 {
			return nil, fmt.Errorf("%w: truncated option header", ErrMalformedPacket)
		}
		code := binary.BigEndian.Uint16(data[offset : offset+2])
		length := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4
		if length > len(data)-offset {
			return nil, fmt.Errorf("%w: option %d exceeds the packet", ErrMalformedPacket, code)
		}
		options = append(options, Option{Code: code, Data: append([]byte(nil), data[offset:offset+length]...)})
		offset += length
	}
	return options, nil
}

func isRelayMessage(messageType byte) bool {
	return messageType == MessageRelayForward || messageType == MessageRelayReply
}
