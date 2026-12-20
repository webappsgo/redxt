package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// ForwardTSIGUpdate sends an authenticated RFC 2136 UPDATE to the first
// configured master that returns a DNS response.
func ForwardTSIGUpdate(ctx context.Context, primaries []string, request *mdns.Msg, keyName, algorithm, secret string) (*mdns.Msg, error) {
	if request == nil || request.Opcode != mdns.OpcodeUpdate || len(primaries) == 0 {
		return nil, errors.New("dns: a DNS UPDATE and configured masters are required")
	}
	keyName = mdns.CanonicalName(strings.TrimSpace(keyName))
	if keyName == "." || algorithm == "" || secret == "" {
		return nil, errors.New("dns: an active TSIG credential is required for update forwarding")
	}
	var failures []string
	for _, primary := range primaries {
		endpoint, err := canonicalTransferEndpoint(primary)
		if err != nil {
			failures = append(failures, "invalid configured master endpoint")
			continue
		}
		outgoing := request.Copy()
		outgoing.SetTsig(keyName, algorithm, 300, time.Now().Unix())
		client := &mdns.Client{Net: "udp", Timeout: 5 * time.Second, TsigSecret: map[string]string{keyName: secret}}
		response, _, err := client.ExchangeContext(ctx, outgoing, endpoint)
		if err != nil {
			failures = append(failures, "master request failed")
			continue
		}
		if response.Truncated {
			outgoing = request.Copy()
			outgoing.SetTsig(keyName, algorithm, 300, time.Now().Unix())
			client.Net = "tcp"
			response, _, err = client.ExchangeContext(ctx, outgoing, endpoint)
			if err != nil {
				failures = append(failures, "master TCP retry failed")
				continue
			}
		}
		return response, nil
	}
	return nil, fmt.Errorf("dns: update forwarding failed for all configured masters: %s", strings.Join(failures, "; "))
}
