package admin

import "testing"

func TestAgentPublicEgressDiffers(t *testing.T) {
	tests := []struct {
		name      string
		serverV4  string
		serverV6  string
		agent     []string
		different bool
	}{
		{name: "different IPv4", serverV4: "1.1.1.1", agent: []string{"8.8.8.8"}, different: true},
		{name: "different IPv6", serverV6: "2606:4700::1", agent: []string{"2606:4700::2"}, different: true},
		{
			name:      "different IPv4 with matching IPv6",
			serverV4:  "1.1.1.1",
			serverV6:  "2606:4700::1",
			agent:     []string{"8.8.8.8", "2606:4700::1"},
			different: true,
		},
		{name: "same public address", serverV4: "1.1.1.1", agent: []string{"1.1.1.1"}},
		{name: "no comparable family", serverV4: "1.1.1.1", agent: []string{"2606:4700::1"}},
		{name: "unavailable server address", serverV4: "not-an-ip", agent: []string{"8.8.8.8"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := AgentPublicEgressDiffers(test.serverV4, test.serverV6, test.agent); got != test.different {
				t.Fatalf("AgentPublicEgressDiffers() = %v, want %v", got, test.different)
			}
		})
	}
}
