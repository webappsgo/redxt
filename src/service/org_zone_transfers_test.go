package service

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestZoneNameServerTargetsUsesOnlyApexNSRecords(t *testing.T) {
	records := []model.Record{
		{Type: "NS", Name: "@", RData: "ns1.example.test."},
		{Type: "NS", Name: "example.test.", RData: "ns1.example.test."},
		{Type: "NS", Name: "@", RData: "ns2.example.test."},
		{Type: "NS", Name: "sub", RData: "ns3.example.test."},
		{Type: "NS", Name: "@", RData: "ns4.example.test.", Disabled: true},
	}
	targets, err := zoneNameServerTargets("example.test.", records)
	if err != nil {
		t.Fatalf("zoneNameServerTargets: %v", err)
	}
	if len(targets) != 2 || targets[0] != "ns1.example.test." || targets[1] != "ns2.example.test." {
		t.Fatalf("targets = %#v, want ns1 and ns2", targets)
	}
}

func TestZoneNameServerTargetsRejectsInvalidApexNS(t *testing.T) {
	_, err := zoneNameServerTargets("example.test.", []model.Record{{Type: "NS", Name: "@", RData: "not a hostname"}})
	if err == nil {
		t.Fatal("invalid NS record was accepted")
	}
}

func TestZoneNotifyTargetsIncludesConfiguredPrivateEndpoint(t *testing.T) {
	targets, err := zoneNotifyTargets("example.test.", nil, []string{"192.168.4.10:5300"})
	if err != nil {
		t.Fatalf("zoneNotifyTargets: %v", err)
	}
	if len(targets) != 1 || targets[0].endpoint != "192.168.4.10:5300" || targets[0].host != "192.168.4.10" || targets[0].port != "5300" || targets[0].publicOnly {
		t.Fatalf("targets = %#v, want explicitly configured private endpoint", targets)
	}
	ips, err := resolveDNSIPs(context.Background(), targets[0].host, targets[0].publicOnly)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("192.168.4.10")) {
		t.Fatalf("resolveDNSIPs(configured private endpoint) = %v, %v", ips, err)
	}
}

func TestResolvePublicDNSIPsRejectsPrivateTargets(t *testing.T) {
	for _, target := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "::1"} {
		if _, err := resolvePublicDNSIPs(context.Background(), target); err == nil {
			t.Errorf("resolvePublicDNSIPs(%q) succeeded, want private address rejected", target)
		}
	}
	ips, err := resolvePublicDNSIPs(context.Background(), "8.8.8.8")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("8.8.8.8")) {
		t.Fatalf("resolvePublicDNSIPs(public IP) = %v, %v", ips, err)
	}
}

func TestOrgNotifyTSIGRequiresMatchingGrantAndDecryptsKey(t *testing.T) {
	svc := newTestService(t)
	owner := newUser(t, svc, "notify-owner")
	org := newOrg(t, svc, owner.ID, "notify-org")
	ctx := context.Background()
	result, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "notify-key.example.test", "hmac-sha256",
		[]TSIGGrant{{Zone: "example.test", Actions: []string{"notify"}}}, false, nil)
	if err != nil {
		t.Fatalf("CreateTSIGKey: %v", err)
	}
	name, algorithm, secret, err := svc.orgNotifyTSIG(ctx, org.ID, "example.test.")
	if err != nil {
		t.Fatalf("orgNotifyTSIG: %v", err)
	}
	if name != "notify-key.example.test." || algorithm != "hmac-sha256." || secret != result.Secret {
		t.Fatalf("orgNotifyTSIG = (%q, %q, redacted), unexpected key metadata or secret", name, algorithm)
	}
	if _, _, _, err = svc.orgNotifyTSIG(ctx, org.ID, "other.example.test."); err == nil {
		t.Fatal("key grant for another zone was accepted")
	}
}

func TestAuthorizeZoneTransferUsesExplicitSourceNetworks(t *testing.T) {
	svc := newTestService(t)
	owner := newUser(t, svc, "transfer-acl-owner")
	org := newOrg(t, svc, owner.ID, "transfer-acl-org")
	ctx := context.Background()
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{
		Name: "transfer-acl.example.test", AllowTransfer: []string{"192.0.2.0/24"},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err := svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	for _, test := range []struct {
		address string
		want    bool
	}{
		{address: "192.0.2.53", want: true},
		{address: "192.0.3.53", want: false},
	} {
		allowed, err := AuthorizeZoneTransfer(ctx, svc.store, "", zone.Name, test.address, time.Now().UTC())
		if err != nil || allowed != test.want {
			t.Errorf("AuthorizeZoneTransfer(%q) = (%v, %v), want (%v, nil)", test.address, allowed, err, test.want)
		}
	}
}

func TestNotifyOrgZoneSendsTSIGToConfiguredPrivatePort(t *testing.T) {
	privateIP := privateTestIPv4(t)
	packet, err := net.ListenPacket("udp", net.JoinHostPort(privateIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	port := packet.LocalAddr().(*net.UDPAddr).Port
	if err := packet.Close(); err != nil {
		t.Fatal(err)
	}
	const keyName = "notify-key.example.test."
	secret := ""
	provider := dnsservice.NewDynamicTSIGProvider(func(gotName string) (dnsservice.TSIGCredential, error) {
		if gotName != keyName {
			t.Errorf("server received TSIG key %q, want %q", gotName, keyName)
		}
		return dnsservice.TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	server, err := dnsservice.StartDo53(privateIP, port, mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetReply(request)
		if signature := request.IsTsig(); signature != nil {
			response.SetTsig(signature.Hdr.Name, signature.Algorithm, signature.Fudge, time.Now().Unix())
		}
		_ = writer.WriteMsg(response)
	}), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Shutdown() })

	svc := newTestService(t)
	owner := newUser(t, svc, "notify-target-owner")
	org := newOrg(t, svc, owner.ID, "notify-target-org")
	ctx := context.Background()
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{
		Name: "notify.example.test", AlsoNotify: []string{net.JoinHostPort(privateIP, strconv.Itoa(port))},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err := svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	key, err := svc.CreateTSIGKey(ctx, org.ID, owner.ID, "notify-key.example.test", "hmac-sha256",
		[]TSIGGrant{{Zone: zone.Name, Actions: []string{"notify"}}}, false, nil)
	if err != nil {
		t.Fatalf("CreateTSIGKey: %v", err)
	}
	secret = key.Secret
	result, err := svc.NotifyOrgZone(ctx, org.ID, owner.ID, zone.ID)
	if err != nil {
		t.Fatalf("NotifyOrgZone: %v", err)
	}
	if result["status"] != "sent" {
		t.Fatalf("NotifyOrgZone status = %v, want sent; result = %#v", result["status"], result)
	}
	targets, ok := result["targets"].([]OrgZoneTransferEvent)
	if !ok || len(targets) != 1 || targets[0].Target != net.JoinHostPort(privateIP, strconv.Itoa(port)) || targets[0].Status != "sent" {
		t.Fatalf("NotifyOrgZone targets = %#v, want the configured private endpoint sent", result["targets"])
	}
}

func privateTestIPv4(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("list interface addresses: %v", err)
	}
	for _, raw := range addresses {
		ip, _, err := net.ParseCIDR(raw.String())
		if err != nil || ip.To4() == nil || !ip.IsPrivate() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		return ip.String()
	}
	t.Skip("a private IPv4 interface address is required for the private NOTIFY integration test")
	return ""
}

func TestOrgZoneTransfersReturnsOnlyZoneNotifyHistory(t *testing.T) {
	svc := newTestService(t)
	owner := newUser(t, svc, "transfer-history-owner")
	outsider := newUser(t, svc, "transfer-history-outsider")
	org := newOrg(t, svc, owner.ID, "transfer-history-org")
	ctx := context.Background()
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "history.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	svc.recordOrgNotify(ctx, org.ID, owner.ID, zone.ID, "ns1.example.test.", "sent", "")
	svc.recordOrgNotify(ctx, org.ID, owner.ID, zone.ID+1, "ns2.example.test.", "failed", "")

	result, err := svc.OrgZoneTransfers(ctx, org.ID, owner.ID, zone.ID)
	if err != nil {
		t.Fatalf("OrgZoneTransfers: %v", err)
	}
	history, ok := result["history"].([]OrgZoneTransferEvent)
	if !ok || len(history) != 1 || history[0].Target != "ns1.example.test." || history[0].Status != "sent" {
		t.Fatalf("history = %#v, want the one event for zone %d", result["history"], zone.ID)
	}
	if _, err := svc.OrgZoneTransfers(ctx, org.ID, outsider.ID, zone.ID); err != ErrNotFound {
		t.Fatalf("outsider access error = %v, want ErrNotFound", err)
	}
}
