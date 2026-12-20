package dhcpv6

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var relaySiteIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

var relayInterfaceIDMagic = [4]byte{'R', 'D', 'X', 2}

// RelayInterfaceID carries the agent and operator-defined link identity in
// the opaque DHCPv6 Interface-ID option.
type RelayInterfaceID struct {
	AgentID       string
	ScopeID       int64
	SiteID        string
	InterfaceName string
}

// EncodeRelayInterfaceID returns a versioned, length-prefixed Interface-ID.
func EncodeRelayInterfaceID(identity RelayInterfaceID) ([]byte, error) {
	if identity.AgentID == "" || len(identity.AgentID) > 128 || strings.TrimSpace(identity.AgentID) != identity.AgentID || identity.ScopeID < 1 ||
		!relaySiteIdentifierPattern.MatchString(identity.SiteID) || identity.InterfaceName == "" ||
		len(identity.InterfaceName) > 255 || strings.TrimSpace(identity.InterfaceName) != identity.InterfaceName {
		return nil, fmt.Errorf("dhcpv6: invalid relay Interface-ID")
	}
	for _, value := range []string{identity.AgentID, identity.SiteID, identity.InterfaceName} {
		for _, char := range value {
			if char < 0x20 || char == 0x7f {
				return nil, fmt.Errorf("dhcpv6: relay Interface-ID contains a control character")
			}
		}
	}
	encoded := make([]byte, 18, 18+len(identity.AgentID)+len(identity.SiteID)+len(identity.InterfaceName))
	copy(encoded[:4], relayInterfaceIDMagic[:])
	binary.BigEndian.PutUint64(encoded[4:12], uint64(identity.ScopeID))
	for index, value := range []string{identity.AgentID, identity.SiteID, identity.InterfaceName} {
		binary.BigEndian.PutUint16(encoded[12+2*index:], uint16(len(value)))
		encoded = append(encoded, value...)
	}
	return encoded, nil
}

// ParseRelayInterfaceID validates and decodes the redxt Interface-ID form.
func ParseRelayInterfaceID(encoded []byte) (RelayInterfaceID, error) {
	if len(encoded) < 18 || !bytes.Equal(encoded[:4], relayInterfaceIDMagic[:]) {
		return RelayInterfaceID{}, fmt.Errorf("dhcpv6: invalid relay Interface-ID")
	}
	values := make([]string, 3)
	offset := 18
	for index := range values {
		length := int(binary.BigEndian.Uint16(encoded[12+2*index : 14+2*index]))
		if length > len(encoded)-offset {
			return RelayInterfaceID{}, fmt.Errorf("dhcpv6: truncated relay Interface-ID")
		}
		values[index] = string(encoded[offset : offset+length])
		offset += length
	}
	if offset != len(encoded) {
		return RelayInterfaceID{}, fmt.Errorf("dhcpv6: relay Interface-ID has trailing data")
	}
	identity := RelayInterfaceID{AgentID: values[0], ScopeID: int64(binary.BigEndian.Uint64(encoded[4:12])), SiteID: values[1], InterfaceName: values[2]}
	if _, err := EncodeRelayInterfaceID(identity); err != nil {
		return RelayInterfaceID{}, err
	}
	return identity, nil
}

// EncapsulateRelayForward wraps a client message with this agent's explicit
// interface identity before forwarding it to the primary DHCPv6 server.
func EncapsulateRelayForward(client Packet, linkAddress, peerAddress netip.Addr, identity RelayInterfaceID) (Packet, error) {
	if !linkAddress.IsValid() || !linkAddress.Is6() || linkAddress.Is4In6() ||
		!peerAddress.IsValid() || !peerAddress.Is6() || peerAddress.Is4In6() {
		return Packet{}, fmt.Errorf("dhcpv6: relay addresses must be IPv6")
	}
	clientWire, err := MarshalPacket(client)
	if err != nil || isRelayMessage(client.MessageType) {
		return Packet{}, fmt.Errorf("dhcpv6: invalid client packet for relay")
	}
	interfaceID, err := EncodeRelayInterfaceID(identity)
	if err != nil {
		return Packet{}, err
	}
	return Packet{
		MessageType: MessageRelayForward,
		LinkAddress: linkAddress,
		PeerAddress: peerAddress,
		Options: []Option{
			{Code: OptionInterfaceID, Data: interfaceID},
			{Code: OptionRelayMsg, Data: clientWire},
		},
	}, nil
}

// DecapsulateRelayReply verifies each returning Interface-ID before exposing
// the innermost server reply to the client-facing relay listener.
func DecapsulateRelayReply(reply Packet, expected RelayInterfaceID) (Packet, error) {
	for reply.MessageType == MessageRelayReply {
		if len(reply.Options) == 0 {
			return Packet{}, fmt.Errorf("dhcpv6: relay-reply has no options")
		}
		var relayMessage []byte
		var interfaceID []byte
		for _, option := range reply.Options {
			switch option.Code {
			case OptionRelayMsg:
				if relayMessage != nil {
					return Packet{}, fmt.Errorf("dhcpv6: relay-reply has duplicate relay-message")
				}
				relayMessage = option.Data
			case OptionInterfaceID:
				if interfaceID != nil {
					return Packet{}, fmt.Errorf("dhcpv6: relay-reply has duplicate Interface-ID")
				}
				interfaceID = option.Data
			}
		}
		if relayMessage == nil || interfaceID == nil {
			return Packet{}, fmt.Errorf("dhcpv6: relay-reply is missing required identity")
		}
		parsed, err := ParseRelayInterfaceID(interfaceID)
		if err != nil || parsed != expected {
			return Packet{}, fmt.Errorf("dhcpv6: relay-reply Interface-ID does not match this agent link")
		}
		inner, err := ParsePacket(relayMessage)
		if err != nil {
			return Packet{}, err
		}
		reply = inner
	}
	if reply.MessageType != MessageAdvertise && reply.MessageType != MessageReply {
		return Packet{}, fmt.Errorf("dhcpv6: relay response is not an Advertise or Reply")
	}
	return reply, nil
}
