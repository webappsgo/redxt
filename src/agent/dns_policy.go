package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/security"
)

const maxAgentDNSZoneAssignments = 256
const maxAgentDNSZonePolicyBytes = 64 << 10

type agentDNSZonePolicy struct {
	Assignments *[]AgentDNSZoneAssignment `json:"assignments"`
}

func decodeAgentDNSZonePolicy(body json.RawMessage, agentID, encodedPrivateKey string) ([]AgentDNSZoneAssignment, error) {
	if len(body) == 0 || len(body) > maxAgentDNSZonePolicyBytes || agentID == "" {
		return nil, fmt.Errorf("invalid DNS zone policy size or identity")
	}
	privateKey, err := decodeAgentInstructionPrivateKey(encodedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("DNS zone policy encryption key is unavailable")
	}
	var policy agentDNSZonePolicy
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF || policy.Assignments == nil || len(*policy.Assignments) > maxAgentDNSZoneAssignments {
		return nil, fmt.Errorf("invalid DNS zone assignment list")
	}
	seenIDs := make(map[int64]struct{}, len(*policy.Assignments))
	seenNames := make(map[string]struct{}, len(*policy.Assignments))
	for i := range *policy.Assignments {
		assignment := &(*policy.Assignments)[i]
		if err := validateAgentDNSZoneAssignment(*assignment, agentID, privateKey); err != nil {
			return nil, fmt.Errorf("invalid DNS zone assignment: %w", err)
		}
		if _, exists := seenIDs[assignment.ZoneID]; exists {
			return nil, fmt.Errorf("duplicate DNS zone assignment ID")
		}
		if _, exists := seenNames[assignment.ZoneName]; exists {
			return nil, fmt.Errorf("duplicate DNS zone assignment name")
		}
		seenIDs[assignment.ZoneID] = struct{}{}
		seenNames[assignment.ZoneName] = struct{}{}
	}
	return *policy.Assignments, nil
}

func validateAgentDNSZoneAssignment(assignment AgentDNSZoneAssignment, agentID string, privateKey []byte) error {
	if assignment.ZoneID < 1 || assignment.ZoneName == "." || assignment.ZoneName != mdns.CanonicalName(assignment.ZoneName) {
		return fmt.Errorf("invalid zone identity")
	}
	if _, valid := mdns.IsDomainName(assignment.ZoneName); !valid {
		return fmt.Errorf("invalid zone name")
	}
	if len(assignment.Primaries) == 0 || len(assignment.Primaries) > 16 {
		return fmt.Errorf("invalid transfer primary list")
	}
	seenPrimaries := make(map[string]struct{}, len(assignment.Primaries))
	for _, primary := range assignment.Primaries {
		host, portText, err := net.SplitHostPort(primary)
		port, portErr := strconv.Atoi(portText)
		if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 || strings.TrimSpace(primary) != primary {
			return fmt.Errorf("invalid transfer primary endpoint")
		}
		canonical := net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), strconv.Itoa(port))
		if _, exists := seenPrimaries[canonical]; exists {
			return fmt.Errorf("duplicate transfer primary endpoint")
		}
		seenPrimaries[canonical] = struct{}{}
	}
	if assignment.RefreshSecond == 0 || assignment.RetrySecond == 0 || assignment.ExpireSecond == 0 {
		return fmt.Errorf("invalid zone transfer timers")
	}
	keyName := mdns.CanonicalName(assignment.TransferKey.Name)
	if keyName == "." || assignment.TransferKey.Name != keyName {
		return fmt.Errorf("invalid transfer key name")
	}
	if _, valid := mdns.IsDomainName(keyName); !valid {
		return fmt.Errorf("invalid transfer key name")
	}
	switch strings.ToLower(assignment.TransferKey.Algorithm) {
	case "hmac-sha512", "hmac-sha384", "hmac-sha256", "hmac-sha224", "hmac-sha1", "hmac-md5":
	default:
		return fmt.Errorf("unsupported transfer key algorithm")
	}
	context := agentDNSZoneSecretContext(agentID, assignment.ZoneID, assignment.ZoneName)
	secret, err := security.DecryptAgentSecret(privateKey, context, assignment.TransferKey.Secret)
	if err != nil {
		return fmt.Errorf("transfer key envelope authentication failed")
	}
	clear(secret)
	return nil
}

func agentDNSZoneSecretContext(agentID string, zoneID int64, zoneName string) string {
	return agentID + "\x00" + strconv.FormatInt(zoneID, 10) + "\x00" + zoneName
}
