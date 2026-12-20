package dhcpv4

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strings"
)

const (
	OptionRelayAgentInformation byte = 82
	relayCircuitIDSuboption     byte = 1
	relayRemoteIDSuboption      byte = 2
)

var relaySiteIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// RelayIdentity identifies one authorized agent and its operator-defined
// network attachment without treating equal subnet prefixes as one network.
type RelayIdentity struct {
	AgentID   string
	ScopeID   int64
	CircuitID [sha256.Size]byte
}

var relayRemoteIDMagic = [4]byte{'R', 'D', 'X', 1}

// RelayCircuitID derives a stable circuit identifier from a site and the
// receiving interface name. The server derives the same value from its
// authorized assignment when it validates the relay.
func RelayCircuitID(scopeID int64, siteID, interfaceName string) [sha256.Size]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s", scopeID, siteID, interfaceName)))
}

// EncodeRelayAgentInformation builds the closed RFC 3046 identity option
// used by redxt agents: Circuit-ID plus Remote-ID, with no vendor data.
func EncodeRelayAgentInformation(agentID string, scopeID int64, siteID, interfaceName string) ([]byte, error) {
	if agentID == "" || len(agentID) > 128 || strings.TrimSpace(agentID) != agentID || scopeID < 1 ||
		!relaySiteIDPattern.MatchString(siteID) ||
		interfaceName == "" || len(interfaceName) > 255 || strings.TrimSpace(interfaceName) != interfaceName {
		return nil, fmt.Errorf("dhcpv4: invalid relay identity")
	}
	for _, value := range []string{agentID, siteID, interfaceName} {
		for _, char := range value {
			if char < 0x20 || char == 0x7f {
				return nil, fmt.Errorf("dhcpv4: relay identity contains a control character")
			}
		}
	}
	circuitID := RelayCircuitID(scopeID, siteID, interfaceName)
	remoteID := make([]byte, 14, 14+len(agentID))
	copy(remoteID[:4], relayRemoteIDMagic[:])
	binary.BigEndian.PutUint16(remoteID[4:6], uint16(len(agentID)))
	binary.BigEndian.PutUint64(remoteID[6:14], uint64(scopeID))
	remoteID = append(remoteID, agentID...)
	value := make([]byte, 0, 2+len(circuitID)+2+len(remoteID))
	value = append(value, relayCircuitIDSuboption, byte(len(circuitID)))
	value = append(value, circuitID[:]...)
	value = append(value, relayRemoteIDSuboption, byte(len(remoteID)))
	value = append(value, remoteID...)
	return value, nil
}

// EncapsulateRelayRequest adds this agent's hop and interface identity to a
// direct client packet before forwarding it to the primary DHCPv4 service.
func EncapsulateRelayRequest(request Packet, linkAddress net.IP, agentID string, scopeID int64, siteID, interfaceName string) (Packet, error) {
	linkIP := linkAddress.To4()
	if request.Op != BOOTPRequest || linkIP == nil || linkIP.IsUnspecified() || linkIP.IsMulticast() ||
		!isZeroIPv4(request.GIAddr) || request.Hops >= 16 {
		return Packet{}, fmt.Errorf("dhcpv4: packet is not eligible for agent relay")
	}
	if len(request.Options[OptionRelayAgentInformation]) != 0 {
		return Packet{}, fmt.Errorf("dhcpv4: client packet already contains relay-agent information")
	}
	identity, err := EncodeRelayAgentInformation(agentID, scopeID, siteID, interfaceName)
	if err != nil {
		return Packet{}, err
	}
	forwarded := clonePacket(request)
	forwarded.Hops++
	forwarded.GIAddr = append(net.IP(nil), linkIP...)
	forwarded.Options[OptionRelayAgentInformation] = identity
	return forwarded, nil
}

// DecapsulateRelayResponse removes relay metadata after checking that the
// server response belongs to this agent's link.
func DecapsulateRelayResponse(response Packet, linkAddress net.IP, agentID string, scopeID int64, siteID, interfaceName string) (Packet, error) {
	linkIP := linkAddress.To4()
	if response.Op != BOOTPReply || linkIP == nil || !response.GIAddr.Equal(linkIP) ||
		len(response.Options[OptionRelayAgentInformation]) == 0 {
		return Packet{}, fmt.Errorf("dhcpv4: response does not match this relay link")
	}
	identity, err := ParseRelayAgentInformation(response.Options[OptionRelayAgentInformation])
	if err != nil {
		return Packet{}, err
	}
	if identity.AgentID != agentID || identity.CircuitID != RelayCircuitID(scopeID, siteID, interfaceName) {
		return Packet{}, fmt.Errorf("dhcpv4: response relay identity does not match this agent link")
	}
	clientResponse := clonePacket(response)
	delete(clientResponse.Options, OptionRelayAgentInformation)
	clientResponse.GIAddr = net.IPv4zero
	return clientResponse, nil
}

// ParseRelayAgentInformation accepts the closed redxt Circuit-ID and
// Remote-ID suboptions and rejects duplicates, missing values, and extras.
func ParseRelayAgentInformation(value []byte) (RelayIdentity, error) {
	identity := RelayIdentity{}
	seenCircuit, seenAgent := false, false
	for offset := 0; offset < len(value); {
		if len(value)-offset < 2 {
			return RelayIdentity{}, fmt.Errorf("%w: truncated relay-agent suboption", ErrMalformedPacket)
		}
		code, length := value[offset], int(value[offset+1])
		offset += 2
		if length > len(value)-offset {
			return RelayIdentity{}, fmt.Errorf("%w: relay-agent suboption exceeds its option", ErrMalformedPacket)
		}
		data := value[offset : offset+length]
		offset += length
		switch code {
		case relayCircuitIDSuboption:
			if seenCircuit || len(data) != sha256.Size {
				return RelayIdentity{}, fmt.Errorf("%w: invalid relay-agent Circuit-ID", ErrMalformedPacket)
			}
			copy(identity.CircuitID[:], data)
			seenCircuit = true
		case relayRemoteIDSuboption:
			if seenAgent || len(data) < 15 || len(data) > 142 || !bytes.Equal(data[:4], relayRemoteIDMagic[:]) {
				return RelayIdentity{}, fmt.Errorf("%w: invalid relay-agent Remote-ID", ErrMalformedPacket)
			}
			agentLength := int(binary.BigEndian.Uint16(data[4:6]))
			identity.ScopeID = int64(binary.BigEndian.Uint64(data[6:14]))
			if agentLength < 1 || agentLength > 128 || agentLength != len(data)-14 || identity.ScopeID < 1 {
				return RelayIdentity{}, fmt.Errorf("%w: invalid relay-agent Remote-ID fields", ErrMalformedPacket)
			}
			identity.AgentID = string(data[14:])
			seenAgent = true
		default:
			return RelayIdentity{}, fmt.Errorf("%w: unsupported relay-agent suboption %d", ErrMalformedPacket, code)
		}
	}
	if !seenCircuit || !seenAgent || strings.TrimSpace(identity.AgentID) != identity.AgentID {
		return RelayIdentity{}, fmt.Errorf("%w: relay-agent identity is incomplete", ErrMalformedPacket)
	}
	for _, char := range identity.AgentID {
		if char < 0x20 || char == 0x7f {
			return RelayIdentity{}, fmt.Errorf("%w: relay-agent Remote-ID contains a control character", ErrMalformedPacket)
		}
	}
	return identity, nil
}

func isZeroIPv4(value net.IP) bool {
	return len(value) == 0 || value.To4() != nil && value.To4().IsUnspecified()
}
