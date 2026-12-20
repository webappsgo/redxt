package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDecodeAgentDHCPRelayPolicyKeepsNetworkIdentitySeparateFromCIDR(t *testing.T) {
	body := json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"},{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-b","interface_name":"eth1"}]}`)
	assignments, err := decodeAgentDHCPRelayPolicy(body)
	if err != nil {
		t.Fatalf("decodeAgentDHCPRelayPolicy: %v", err)
	}
	if len(assignments) != 2 || assignments[0].SiteID != "site-a" || assignments[1].SiteID != "site-b" {
		t.Fatalf("assignments collapsed or reordered incorrectly: %+v", assignments)
	}
}

func TestDecodeAgentDHCPRelayPolicyRejectsInvalidBindings(t *testing.T) {
	for _, body := range []string{
		`{}`,
		`{"assignments":null}`,
		`{"assignments":[{"scope_id":0,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"}]}`,
		`{"assignments":[{"scope_id":7,"family":"ipv6","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"}]}`,
		`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.1/24","site_id":"site-a","interface_name":"eth0"}]}`,
		`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0","command":"bad"}]}`,
	} {
		if _, err := decodeAgentDHCPRelayPolicy(json.RawMessage(body)); err == nil {
			t.Errorf("decodeAgentDHCPRelayPolicy accepted %s", body)
		}
	}
}

func TestValidateAgentDHCPRelayInterfacesRequiresLocalInterface(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatalf("net.Interfaces() = %v, %v", interfaces, err)
	}
	assignment := relayAssignmentForInterface(t, interfaces)
	if err := validateAgentDHCPRelayInterfaces([]DHCPRelayAssignment{assignment}); err != nil {
		t.Fatalf("validateAgentDHCPRelayInterfaces rejected an existing interface: %v", err)
	}
	assignment.InterfaceName = "redxt-interface-that-does-not-exist"
	if err := validateAgentDHCPRelayInterfaces([]DHCPRelayAssignment{assignment}); err == nil {
		t.Fatal("validateAgentDHCPRelayInterfaces accepted an unknown interface")
	}
}

func TestAgentDHCPRelayLinkAddressRequiresAnAddressInTheAssignedSubnet(t *testing.T) {
	tests := []struct {
		name       string
		assignment DHCPRelayAssignment
		addresses  []string
		want       string
		wantErr    bool
	}{
		{
			name:       "IPv4 matching interface address",
			assignment: DHCPRelayAssignment{Family: "ipv4", Subnet: "192.168.2.0/24"},
			addresses:  []string{"127.0.0.1/8", "192.168.2.12/24", "192.168.2.11/24"},
			want:       "192.168.2.11",
		},
		{
			name:       "IPv6 matching interface address",
			assignment: DHCPRelayAssignment{Family: "ipv6", Subnet: "2001:db8:2::/64"},
			addresses:  []string{"fe80::2/64", "2001:db8:2::12/64"},
			want:       "2001:db8:2::12",
		},
		{
			name:       "no address in subnet",
			assignment: DHCPRelayAssignment{Family: "ipv4", Subnet: "192.168.2.0/24"},
			addresses:  []string{"192.168.3.12/24", "::1/128"},
			wantErr:    true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := agentDHCPRelayLinkAddress(test.assignment, test.addresses)
			if (err != nil) != test.wantErr {
				t.Fatalf("agentDHCPRelayLinkAddress() error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && got.String() != test.want {
				t.Fatalf("agentDHCPRelayLinkAddress() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestApplyAgentDHCPRelayPolicyPersistsAndReplacesAssignments(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatalf("net.Interfaces() = %v, %v", interfaces, err)
	}
	assignment := relayAssignmentForInterface(t, interfaces)
	cfg := DefaultConfig()
	cfg.DHCPRelay = []DHCPRelayAssignment{{ScopeID: 2, Family: "ipv4", Subnet: "10.0.0.0/24", SiteID: "old", InterfaceName: "eth0"}}
	path := filepath.Join(t.TempDir(), "agent.yml")
	body, err := json.Marshal(agentDHCPRelayPolicy{Assignments: &[]DHCPRelayAssignment{{
		ScopeID: 7, Family: assignment.Family, Subnet: assignment.Subnet, SiteID: "site-a", InterfaceName: assignment.InterfaceName,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	payload := agentPolicyPayload{
		Sequence: 4,
		Type:     "dhcp.relay",
		Body:     body,
	}
	if err := applyAgentPolicyInstruction(cfg, "signing-key", payload, path); err != nil {
		t.Fatalf("applyAgentPolicyInstruction: %v", err)
	}
	want := []DHCPRelayAssignment{{ScopeID: 7, Family: assignment.Family, Subnet: assignment.Subnet, SiteID: "site-a", InterfaceName: assignment.InterfaceName}}
	if !reflect.DeepEqual(cfg.DHCPRelay, want) || cfg.LastPolicySequence != 4 {
		t.Fatalf("applied relay policy = %+v, sequence %d", cfg.DHCPRelay, cfg.LastPolicySequence)
	}
	loaded, err := LoadConfig(path)
	if err != nil || !reflect.DeepEqual(loaded.DHCPRelay, want) || loaded.LastPolicySequence != 4 {
		t.Fatalf("persisted relay policy = %+v, sequence %d, error %v", loaded.DHCPRelay, loaded.LastPolicySequence, err)
	}
}

func relayAssignmentForInterface(t *testing.T, interfaces []net.Interface) DHCPRelayAssignment {
	t.Helper()
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, value := range addresses {
			prefix, err := netip.ParsePrefix(value.String())
			if err != nil {
				continue
			}
			address := prefix.Addr().Unmap()
			if !address.IsValid() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
				continue
			}
			family := "ipv6"
			if address.Is4() {
				family = "ipv4"
			}
			return DHCPRelayAssignment{Family: family, Subnet: prefix.Masked().String(), InterfaceName: iface.Name}
		}
	}
	t.Skip("no non-loopback interface address is available")
	return DHCPRelayAssignment{}
}

func TestApplyAgentDHCPRelayPolicyRejectsUnavailableInterfaceWithoutChangingState(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LastPolicySequence = 3
	path := filepath.Join(t.TempDir(), "agent.yml")
	payload := agentPolicyPayload{
		Sequence: 4,
		Type:     "dhcp.relay",
		Body:     json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"redxt-interface-that-does-not-exist"}]}`),
	}
	if err := applyAgentPolicyInstruction(cfg, "signing-key", payload, path); err == nil {
		t.Fatal("applyAgentPolicyInstruction accepted a missing local interface")
	}
	if cfg.LastPolicySequence != 3 || len(cfg.DHCPRelay) != 0 {
		t.Fatalf("rejected relay policy changed state: sequence=%d assignments=%+v", cfg.LastPolicySequence, cfg.DHCPRelay)
	}
}

func TestApplyAgentDHCPRelayPolicyRejectsSubnetWithoutInterfaceAddress(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatalf("net.Interfaces() = %v, %v", interfaces, err)
	}
	assignment := relayAssignmentForInterface(t, interfaces)
	old := assignment
	old.ScopeID = 2
	old.SiteID = "existing"
	cfg := DefaultConfig()
	cfg.LastPolicySequence = 3
	cfg.DHCPRelay = []DHCPRelayAssignment{old}
	path := filepath.Join(t.TempDir(), "agent.yml")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig existing policy: %v", err)
	}
	assignment.ScopeID = 7
	assignment.SiteID = "site-a"
	if assignment.Family == "ipv4" {
		assignment.Subnet = "198.18.0.0/15"
	} else {
		assignment.Subnet = "2001:db8:ffff::/64"
	}
	body, err := json.Marshal(agentDHCPRelayPolicy{Assignments: &[]DHCPRelayAssignment{assignment}})
	if err != nil {
		t.Fatal(err)
	}
	payload := agentPolicyPayload{Sequence: 4, Type: "dhcp.relay", Body: body}
	if err := applyAgentPolicyInstruction(cfg, "signing-key", payload, path); err == nil {
		t.Fatal("applyAgentPolicyInstruction accepted a subnet absent from the assigned interface")
	}
	if cfg.LastPolicySequence != 3 || !reflect.DeepEqual(cfg.DHCPRelay, []DHCPRelayAssignment{old}) {
		t.Fatalf("rejected relay policy changed memory state: sequence=%d assignments=%+v", cfg.LastPolicySequence, cfg.DHCPRelay)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.LastPolicySequence != 3 || !reflect.DeepEqual(loaded.DHCPRelay, []DHCPRelayAssignment{old}) {
		t.Fatalf("rejected relay policy changed persisted state: sequence=%d assignments=%+v error=%v", loaded.LastPolicySequence, loaded.DHCPRelay, err)
	}
}
