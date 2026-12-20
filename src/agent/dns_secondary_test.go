package main

import (
	"context"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	reddns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/security"
)

type agentTestDNSPrimary struct {
	expire uint32
}

type agentTestDNSIXFRPrimary struct {
	mu            sync.RWMutex
	zone          reddns.Zone
	records       []reddns.Record
	historySerial uint32
	history       string
	ixfrRequests  []uint32
	axfrRequests  int
}

func (primary *agentTestDNSIXFRPrimary) AuthoritativeZone(_ context.Context, qname string) (reddns.Zone, bool, error) {
	primary.mu.RLock()
	defer primary.mu.RUnlock()
	if !mdns.IsSubDomain(mdns.CanonicalName(primary.zone.Name), mdns.CanonicalName(qname)) {
		return reddns.Zone{}, false, nil
	}
	return primary.zone, true, nil
}

func (primary *agentTestDNSIXFRPrimary) ZoneRecords(_ context.Context, zoneID int64) ([]reddns.Record, error) {
	primary.mu.RLock()
	defer primary.mu.RUnlock()
	if zoneID != primary.zone.ID {
		return nil, nil
	}
	return append([]reddns.Record(nil), primary.records...), nil
}

func (primary *agentTestDNSIXFRPrimary) ZoneTransferSnapshot(_ context.Context, zoneID int64, requestedSerial uint32, includeHistory bool) (reddns.Zone, []reddns.Record, string, bool, error) {
	primary.mu.Lock()
	defer primary.mu.Unlock()
	if zoneID != primary.zone.ID {
		return reddns.Zone{}, nil, "", false, nil
	}
	if includeHistory {
		primary.ixfrRequests = append(primary.ixfrRequests, requestedSerial)
		return primary.zone, append([]reddns.Record(nil), primary.records...), primary.history,
			requestedSerial == primary.historySerial && primary.history != "", nil
	}
	primary.axfrRequests++
	return primary.zone, append([]reddns.Record(nil), primary.records...), "", false, nil
}

func (primary *agentTestDNSIXFRPrimary) replace(zone reddns.Zone, records []reddns.Record, historySerial uint32, history string) {
	primary.mu.Lock()
	primary.zone = zone
	primary.records = append([]reddns.Record(nil), records...)
	primary.historySerial = historySerial
	primary.history = history
	primary.mu.Unlock()
}

func (primary agentTestDNSPrimary) AuthoritativeZone(_ context.Context, qname string) (reddns.Zone, bool, error) {
	if !mdns.IsSubDomain("example.test.", mdns.CanonicalName(qname)) {
		return reddns.Zone{}, false, nil
	}
	expire := primary.expire
	if expire == 0 {
		expire = 3600
	}
	return reddns.Zone{
		ID: 1, Name: "example.test.", Kind: "primary", Serial: 2026121501, SerialKnown: true,
		MName: "ns1.example.test.", RName: "hostmaster.example.test.", Refresh: 60, Retry: 30, Expire: expire,
		MinimumTTL: 60, SOATTL: 60, DefaultTTL: 60,
	}, true, nil
}

func (agentTestDNSPrimary) ZoneRecords(_ context.Context, zoneID int64) ([]reddns.Record, error) {
	if zoneID != 1 {
		return nil, nil
	}
	return []reddns.Record{{
		Name: "www", Type: "A", Class: "IN", TTL: 60, RData: "192.0.2.41", Healthy: true,
	}}, nil
}

func TestAgentDNSStorePersistsAndRemovesSecondarySnapshots(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := openAgentDNSStore(dataDir)
	if err != nil {
		t.Fatalf("openAgentDNSStore: %v", err)
	}
	zone := reddns.Zone{
		ID: 19, Name: "secondary.example.test.", Kind: "secondary", Serial: 42, SerialKnown: true,
		MName: "ns1.example.test.", RName: "hostmaster.example.test.", Refresh: 60, Retry: 30, Expire: 3600,
		MinimumTTL: 60, SOATTL: 60, DefaultTTL: 60,
	}
	record, err := mdns.NewRR("www.secondary.example.test. 60 IN A 192.0.2.19")
	if err != nil {
		t.Fatalf("parse test record: %v", err)
	}
	if err := store.replace(ctx, reddns.SecondarySnapshot{Zone: zone, Records: []mdns.RR{record}}); err != nil {
		t.Fatalf("replace snapshot: %v", err)
	}
	if got, found, err := store.source.AuthoritativeZone(ctx, "www.secondary.example.test."); err != nil || !found || got.Serial != 42 {
		t.Fatalf("authoritative lookup = %#v, %v, %v", got, found, err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatalf("close initial DNS database: %v", err)
	}
	store, err = openAgentDNSStore(dataDir)
	if err != nil {
		t.Fatalf("reopenAgentDNSStore: %v", err)
	}
	defer func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close reopened DNS database: %v", err)
		}
	}()
	loadedZone, records, found, err := store.current(zone.ID)
	if err != nil || !found || loadedZone.Serial != 42 || len(records) != 1 || records[0].String() != record.String() {
		t.Fatalf("loaded snapshot = %#v, %v, %v, %v", loadedZone, records, found, err)
	}
	loadedRecords, err := store.source.ZoneRecords(ctx, zone.ID)
	if err != nil {
		t.Fatalf("load authoritative records: %v", err)
	}
	if len(loadedRecords) != 1 || loadedRecords[0].RData != "192.0.2.19" {
		t.Fatalf("authoritative record data = %#v", loadedRecords)
	}
	if err := store.removeUnassigned(ctx, nil); err != nil {
		t.Fatalf("remove unassigned snapshots: %v", err)
	}
	if _, found, err := store.source.AuthoritativeZone(ctx, "www.secondary.example.test."); err != nil || found {
		t.Fatalf("removed zone lookup = found %v, err %v", found, err)
	}
}

func TestAgentDNSZoneSourceStopsServingExpiredSnapshot(t *testing.T) {
	source := newAgentDNSZoneSource()
	source.zones[1] = agentDNSZoneState{
		zone:        reddns.Zone{ID: 1, Name: "expired.example.test.", Kind: "secondary", Expire: 1},
		lastSuccess: time.Now().UTC().Add(-2 * time.Second),
	}
	if _, found, err := source.AuthoritativeZone(context.Background(), "www.expired.example.test."); err != nil || found {
		t.Fatalf("expired zone lookup = found %v, err %v", found, err)
	}
}

func TestAgentDNSStoreUsesAgentDatabasePath(t *testing.T) {
	dataDir := t.TempDir()
	store, err := openAgentDNSStore(dataDir)
	if err != nil {
		t.Fatalf("openAgentDNSStore: %v", err)
	}
	defer func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close DNS database: %v", err)
		}
	}()
	if got, want := store.db.Path(), filepath.Join(dataDir, "db", "agent.db"); got != want {
		t.Fatalf("agent database path = %q, want %q", got, want)
	}
}

func TestAgentDNSStoreTransferCredentialAllowsSharedKeyAcrossZones(t *testing.T) {
	const agentID = "agent-shared-tsig"
	privateKey, publicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("generate agent encryption key: %v", err)
	}
	makeAssignment := func(zoneID int64, zoneName, secret string) AgentDNSZoneAssignment {
		t.Helper()
		envelope, encryptErr := security.EncryptAgentSecret(publicKey,
			agentDNSZoneSecretContext(agentID, zoneID, zoneName), []byte(secret))
		if encryptErr != nil {
			t.Fatalf("encrypt transfer credential: %v", encryptErr)
		}
		return AgentDNSZoneAssignment{
			ZoneID: zoneID, ZoneName: zoneName,
			TransferKey: AgentDNSZoneTransferKey{
				Name: "shared.example.test.", Algorithm: mdns.HmacSHA256, Secret: envelope,
			},
		}
	}
	cfg := &Config{
		Identity: IdentityConfig{AgentID: agentID},
		Auth:     AuthConfig{InstructionPrivateKey: base64.RawURLEncoding.EncodeToString(privateKey)},
	}
	store, err := openAgentDNSStore(t.TempDir())
	if err != nil {
		t.Fatalf("open agent DNS store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close agent DNS store: %v", err)
		}
	})
	store.updatePolicy(cfg, []AgentDNSZoneAssignment{
		makeAssignment(1, "one.example.test.", "same-secret"),
		makeAssignment(2, "two.example.test.", "same-secret"),
	})
	credential, err := store.transferCredential("SHARED.example.test")
	if err != nil {
		t.Fatalf("shared transfer key credential: %v", err)
	}
	if credential.Algorithm != mdns.HmacSHA256 || credential.Secret != "same-secret" {
		t.Fatalf("shared transfer credential = %#v", credential)
	}

	store.updatePolicy(cfg, []AgentDNSZoneAssignment{
		makeAssignment(1, "one.example.test.", "first-secret"),
		makeAssignment(2, "two.example.test.", "second-secret"),
	})
	if _, err := store.transferCredential("shared.example.test."); err == nil {
		t.Fatal("transfer credential accepted different secrets for one TSIG key name")
	}
}

func TestAgentDo53ServesAssignedSnapshotOverUDP(t *testing.T) {
	ctx := context.Background()
	store, err := openAgentDNSStore(t.TempDir())
	if err != nil {
		t.Fatalf("open agent DNS store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close agent DNS store: %v", err)
		}
	})
	zone := reddns.Zone{
		ID: 7, Name: "agent.example.test.", Kind: "secondary", Serial: 12, SerialKnown: true,
		MName: "ns1.example.test.", RName: "hostmaster.example.test.", Refresh: 60, Retry: 30, Expire: 3600,
		MinimumTTL: 60, SOATTL: 60, DefaultTTL: 60,
	}
	record, err := mdns.NewRR("www.agent.example.test. 60 IN A 192.0.2.77")
	if err != nil {
		t.Fatalf("parse test record: %v", err)
	}
	if err := store.replace(ctx, reddns.SecondarySnapshot{Zone: zone, Records: []mdns.RR{record}}); err != nil {
		t.Fatalf("persist assigned zone: %v", err)
	}
	port := reserveAgentDNSPort(t)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("bind agent DNS UDP listener: %v", err)
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		_ = udp.Close()
		t.Fatalf("bind agent DNS TCP listener: %v", err)
	}
	sockets := agentDHCPRelaySockets{dnsUDP: udp, dnsTCP: tcp}
	config := &Config{DNS: DNSListenerConfig{Enabled: true, Address: "127.0.0.1", Port: port}}
	var service *reddns.Service
	if err := ensureAgentDNSListener(store, config, &sockets, &service); err != nil {
		t.Fatalf("start agent DNS listener: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Shutdown(); err != nil {
			t.Errorf("stop agent DNS listener: %v", err)
		}
	})
	request := new(mdns.Msg)
	request.SetQuestion("www.agent.example.test.", mdns.TypeA)
	response, _, err := (&mdns.Client{Net: "udp", Timeout: time.Second}).Exchange(request, address)
	if err != nil {
		t.Fatalf("query agent DNS listener: %v", err)
	}
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 || response.Answer[0].String() != record.String() {
		t.Fatalf("agent DNS response = %#v, want the assigned A record", response)
	}
	response, _, err = (&mdns.Client{Net: "tcp", Timeout: time.Second}).Exchange(request, address)
	if err != nil {
		t.Fatalf("query agent DNS TCP listener: %v", err)
	}
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 || response.Answer[0].String() != record.String() {
		t.Fatalf("agent DNS TCP response = %#v, want the assigned A record", response)
	}
}

func TestAgentDo53AcceptsOnlyAssignedTSIGNotify(t *testing.T) {
	const (
		agentID = "notify-agent"
		zoneID  = int64(29)
		zone    = "notify.example.test."
		keyName = "transfer.notify.example.test."
		secret  = "c2Vjb25kYXJ5LW5vdGlmeS1zZWNyZXQ="
	)
	privateKey, publicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("generate agent encryption key: %v", err)
	}
	envelope, err := security.EncryptAgentSecret(publicKey, agentDNSZoneSecretContext(agentID, zoneID, zone), []byte(secret))
	if err != nil {
		t.Fatalf("encrypt transfer secret: %v", err)
	}
	cfg := &Config{
		Identity: IdentityConfig{AgentID: agentID},
		Auth:     AuthConfig{InstructionPrivateKey: base64.RawURLEncoding.EncodeToString(privateKey)},
	}
	assignment := AgentDNSZoneAssignment{
		ZoneID: zoneID, ZoneName: zone, Primaries: []string{"127.0.0.1:53"},
		RefreshSecond: 60, RetrySecond: 30, ExpireSecond: 3600,
		TransferKey: AgentDNSZoneTransferKey{Name: keyName, Algorithm: mdns.HmacSHA256, Secret: envelope},
	}
	store, err := openAgentDNSStore(t.TempDir())
	if err != nil {
		t.Fatalf("open agent DNS store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close agent DNS store: %v", err)
		}
	})
	store.updatePolicy(cfg, []AgentDNSZoneAssignment{assignment})
	port := reserveAgentDNSPort(t)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("bind agent DNS UDP listener: %v", err)
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		_ = udp.Close()
		t.Fatalf("bind agent DNS TCP listener: %v", err)
	}
	sockets := agentDHCPRelaySockets{dnsUDP: udp, dnsTCP: tcp}
	listenerConfig := &Config{DNS: DNSListenerConfig{Enabled: true}}
	var service *reddns.Service
	if err := ensureAgentDNSListener(store, listenerConfig, &sockets, &service); err != nil {
		t.Fatalf("start agent DNS listener: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Shutdown(); err != nil {
			t.Errorf("stop agent DNS listener: %v", err)
		}
	})
	request := new(mdns.Msg)
	request.SetNotify(zone)
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	client := &mdns.Client{Net: "udp", Timeout: time.Second, TsigSecret: map[string]string{keyName: secret}}
	response, _, err := client.Exchange(request, address)
	if err != nil {
		t.Fatalf("send authenticated NOTIFY: %v", err)
	}
	if response.Rcode != mdns.RcodeSuccess {
		t.Fatalf("authenticated NOTIFY response code = %d", response.Rcode)
	}
	select {
	case got := <-store.notifyQueue:
		if got != zoneID {
			t.Fatalf("queued NOTIFY zone ID = %d, want %d", got, zoneID)
		}
	case <-time.After(time.Second):
		t.Fatal("authenticated NOTIFY did not queue an immediate zone refresh")
	}
	request = new(mdns.Msg)
	request.SetNotify("unassigned.example.test.")
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	response, _, err = client.Exchange(request, address)
	if err != nil {
		t.Fatalf("send unassigned NOTIFY: %v", err)
	}
	if response.Rcode == mdns.RcodeSuccess {
		t.Fatal("agent accepted NOTIFY for an unassigned zone")
	}
	select {
	case got := <-store.notifyQueue:
		t.Fatalf("unassigned NOTIFY queued zone ID %d", got)
	default:
	}
}

func TestAgentDNSListenerConfigDefaultsAndEarlyPeek(t *testing.T) {
	t.Setenv("DNS_PORT", "")
	defaults := DefaultConfig().DNS
	if !defaults.Enabled || defaults.Address != "[::]" || defaults.Port != 53 ||
		defaults.DoT.Enabled || defaults.DoT.Address != "[::]" || defaults.DoT.Port != 853 ||
		defaults.DoQ.Enabled || defaults.DoQ.Address != "[::]" || defaults.DoQ.Port != 853 {
		t.Fatalf("default agent DNS listener = %#v", defaults)
	}
	if got := DefaultConfig().HTTP; got.Address != "[::]" || got.Port != 80 {
		t.Fatalf("default agent health HTTP listener = %#v", got)
	}
	path := filepath.Join(t.TempDir(), "agent.yml")
	cfg := DefaultConfig()
	cfg.DNS.Enabled, cfg.DNS.Address, cfg.DNS.Port = true, "127.0.0.1", 5353
	cfg.DNS.DoT = DNSProtocolListenerConfig{Enabled: true, Address: "127.0.0.1", Port: 8853}
	cfg.DNS.DoQ = DNSProtocolListenerConfig{Enabled: true, Address: "127.0.0.1", Port: 8854}
	cfg.DNS.TLS = DNSTLSConfig{CertFile: "ssl/agent.crt", KeyFile: "ssl/agent.key"}
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save agent config: %v", err)
	}
	peeked, err := peekAgentDNSListenerConfig(path)
	if err != nil || peeked != cfg.DNS {
		t.Fatalf("early DNS config = %#v, err %v, want %#v", peeked, err, cfg.DNS)
	}
	t.Setenv("DNS_PORT", "5354")
	peeked, err = peekAgentDNSListenerConfig(path)
	if err != nil || peeked.Port != 5354 {
		t.Fatalf("DNS_PORT override = %#v, err %v", peeked, err)
	}
	t.Setenv("DNS_PORT", "invalid")
	if _, err := peekAgentDNSListenerConfig(path); err == nil {
		t.Fatal("early DNS config accepted an invalid DNS_PORT")
	}
}

func TestAgentHTTPListenerConfigEarlyPeek(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yml")
	if err := os.WriteFile(path, []byte("http:\n  address: 127.0.0.1\n  port: 8081\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := peekAgentHTTPListenerConfig(path)
	if err != nil || got != (HTTPListenerConfig{Address: "127.0.0.1", Port: 8081}) {
		t.Fatalf("early HTTP config = %#v, err %v", got, err)
	}
	if err := os.WriteFile(path, []byte("http:\n  address: example.test\n  port: 8081\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := peekAgentHTTPListenerConfig(path); err == nil {
		t.Fatal("early HTTP config accepted a hostname instead of an IP address")
	}
}

func TestSyncAgentSecondaryZoneUsesTSIGTransferAndPersistsSnapshot(t *testing.T) {
	const (
		zoneName = "example.test."
		keyName  = "transfer.example.test."
		plain    = "agent secondary transfer secret"
	)
	secret := base64.StdEncoding.EncodeToString([]byte(plain))
	port := reserveAgentDNSPort(t)
	primary := reddns.NewAuthoritativeWithSource(agentTestDNSPrimary{})
	primary.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == zoneName, nil
	})
	provider := reddns.NewDynamicTSIGProvider(func(gotKey string) (reddns.TSIGCredential, error) {
		if gotKey != keyName {
			return reddns.TSIGCredential{}, nil
		}
		return reddns.TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := reddns.StartDo53("127.0.0.1", port, primary.Handler(), provider)
	if err != nil {
		t.Fatalf("start local primary: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Shutdown(); err != nil {
			t.Errorf("stop local primary: %v", err)
		}
	})

	privateKey, publicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("generate agent encryption key: %v", err)
	}
	const agentID = "agent-test"
	const zoneID = int64(19)
	envelope, err := security.EncryptAgentSecret(publicKey, agentDNSZoneSecretContext(agentID, zoneID, zoneName), []byte(secret))
	if err != nil {
		t.Fatalf("encrypt transfer secret: %v", err)
	}
	cfg := &Config{
		Identity: IdentityConfig{AgentID: agentID},
		Auth:     AuthConfig{InstructionPrivateKey: base64.RawURLEncoding.EncodeToString(privateKey)},
	}
	assignment := AgentDNSZoneAssignment{
		ZoneID: zoneID, ZoneName: zoneName, Primaries: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))},
		RefreshSecond: 60, RetrySecond: 30, ExpireSecond: 3600,
		TransferKey: AgentDNSZoneTransferKey{Name: keyName, Algorithm: mdns.HmacSHA256, Secret: envelope},
	}
	store, err := openAgentDNSStore(t.TempDir())
	if err != nil {
		t.Fatalf("open agent DNS store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close agent DNS store: %v", err)
		}
	})
	if err := syncAgentSecondaryZones(context.Background(), store, cfg, []AgentDNSZoneAssignment{assignment}); err != nil {
		t.Fatalf("sync assigned secondary zone: %v", err)
	}
	zone, records, found, err := store.current(zoneID)
	if err != nil || !found || zone.Serial != 2026121501 || len(records) != 1 || records[0].String() != "www.example.test.\t60\tIN\tA\t192.0.2.41" {
		t.Fatalf("synced snapshot = zone %#v, records %v, found %v, err %v", zone, records, found, err)
	}
	if err := syncAgentSecondaryZones(context.Background(), store, cfg, nil); err != nil {
		t.Fatalf("remove revoked assignment: %v", err)
	}
	if _, found, err := store.source.AuthoritativeZone(context.Background(), "www.example.test."); err != nil || found {
		t.Fatalf("revoked zone lookup = found %v, err %v", found, err)
	}
}

func TestSyncAgentSecondaryZoneAppliesLiveTSIGIXFRWithoutAXFRFallback(t *testing.T) {
	const (
		zoneName = "example.test."
		keyName  = "transfer.example.test."
		plain    = "agent secondary IXFR secret"
	)
	secret := base64.StdEncoding.EncodeToString([]byte(plain))
	primaryPort := reserveAgentDNSPort(t)
	primarySource := &agentTestDNSIXFRPrimary{
		zone: reddns.Zone{
			ID: 1, Name: zoneName, Kind: "primary", Serial: 42, SerialKnown: true,
			MName: "ns1.example.test.", RName: "hostmaster.example.test.", Refresh: 60, Retry: 30, Expire: 3600,
			MinimumTTL: 60, SOATTL: 60, DefaultTTL: 60,
		},
		records: []reddns.Record{{Name: "www", Type: "A", Class: "IN", TTL: 60, RData: "192.0.2.41", Healthy: true}},
	}
	primary := reddns.NewAuthoritativeWithSource(primarySource)
	primary.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == zoneName, nil
	})
	provider := reddns.NewDynamicTSIGProvider(func(gotKey string) (reddns.TSIGCredential, error) {
		if gotKey != keyName {
			return reddns.TSIGCredential{}, nil
		}
		return reddns.TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	primaryService, err := reddns.StartDo53("127.0.0.1", primaryPort, primary.Handler(), provider)
	if err != nil {
		t.Fatalf("start live TSIG primary: %v", err)
	}
	t.Cleanup(func() {
		if err := primaryService.Shutdown(); err != nil {
			t.Errorf("stop live TSIG primary: %v", err)
		}
	})

	privateKey, publicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("generate agent encryption key: %v", err)
	}
	const agentID = "agent-ixfr-test"
	const zoneID = int64(19)
	envelope, err := security.EncryptAgentSecret(publicKey, agentDNSZoneSecretContext(agentID, zoneID, zoneName), []byte(secret))
	if err != nil {
		t.Fatalf("encrypt transfer secret: %v", err)
	}
	cfg := &Config{
		Identity: IdentityConfig{AgentID: agentID},
		Auth:     AuthConfig{InstructionPrivateKey: base64.RawURLEncoding.EncodeToString(privateKey)},
	}
	assignment := AgentDNSZoneAssignment{
		ZoneID: zoneID, ZoneName: zoneName,
		Primaries:     []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(primaryPort))},
		RefreshSecond: 60, RetrySecond: 30, ExpireSecond: 3600,
		TransferKey: AgentDNSZoneTransferKey{Name: keyName, Algorithm: mdns.HmacSHA256, Secret: envelope},
	}
	store, err := openAgentDNSStore(t.TempDir())
	if err != nil {
		t.Fatalf("open agent DNS store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close agent DNS store: %v", err)
		}
	})
	ctx := context.Background()
	if err := syncAgentSecondaryZones(ctx, store, cfg, []AgentDNSZoneAssignment{assignment}); err != nil {
		t.Fatalf("perform initial TSIG AXFR: %v", err)
	}
	oldZone := reddns.Zone{
		MName: "ns1.example.test.", RName: "hostmaster.example.test.", Refresh: 60, Retry: 30, Expire: 3600,
		MinimumTTL: 60, SOATTL: 60, DefaultTTL: 60,
	}
	oldVersion := `$ORIGIN example.test.
example.test. 60 IN SOA ns1.example.test. hostmaster.example.test. 42 60 30 3600 60
www 60 IN A 192.0.2.41
`
	primarySource.replace(reddns.Zone{
		ID: 1, Name: zoneName, Kind: "primary", Serial: 43, SerialKnown: true,
		MName: oldZone.MName, RName: oldZone.RName, Refresh: oldZone.Refresh, Retry: oldZone.Retry, Expire: oldZone.Expire,
		MinimumTTL: oldZone.MinimumTTL, SOATTL: oldZone.SOATTL, DefaultTTL: oldZone.DefaultTTL,
	}, []reddns.Record{{Name: "www", Type: "A", Class: "IN", TTL: 60, RData: "192.0.2.42", Healthy: true}}, 42, oldVersion)
	if err := syncAgentSecondaryZones(ctx, store, cfg, []AgentDNSZoneAssignment{assignment}, zoneID); err != nil {
		t.Fatalf("apply live TSIG IXFR: %v", err)
	}
	zone, records, found, err := store.current(zoneID)
	if err != nil || !found || zone.Serial != 43 || len(records) != 1 || records[0].String() != "www.example.test.\t60\tIN\tA\t192.0.2.42" {
		t.Fatalf("incremental snapshot = zone %#v records %v found %v err %v", zone, records, found, err)
	}
	primarySource.mu.RLock()
	ixfrRequests := append([]uint32(nil), primarySource.ixfrRequests...)
	axfrRequests := primarySource.axfrRequests
	primarySource.mu.RUnlock()
	if len(ixfrRequests) != 1 || ixfrRequests[0] != 42 || axfrRequests != 1 {
		t.Fatalf("primary transfer requests: IXFR=%v AXFR=%d; want one IXFR at serial 42 and only initial AXFR", ixfrRequests, axfrRequests)
	}
}

func TestAgentSecondaryTransferAndExpiryThroughLiveDNSListener(t *testing.T) {
	const (
		zoneName = "example.test."
		keyName  = "transfer.example.test."
		plain    = "agent secondary expiry secret"
	)
	secret := base64.StdEncoding.EncodeToString([]byte(plain))
	primaryPort := reserveAgentDNSPort(t)
	primary := reddns.NewAuthoritativeWithSource(agentTestDNSPrimary{expire: 1})
	primary.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == zoneName, nil
	})
	provider := reddns.NewDynamicTSIGProvider(func(gotKey string) (reddns.TSIGCredential, error) {
		if gotKey != keyName {
			return reddns.TSIGCredential{}, nil
		}
		return reddns.TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	primaryService, err := reddns.StartDo53("127.0.0.1", primaryPort, primary.Handler(), provider)
	if err != nil {
		t.Fatalf("start live TSIG primary: %v", err)
	}
	t.Cleanup(func() {
		if err := primaryService.Shutdown(); err != nil {
			t.Errorf("stop live TSIG primary: %v", err)
		}
	})

	privateKey, publicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("generate agent encryption key: %v", err)
	}
	const agentID = "agent-expiry-test"
	const zoneID = int64(29)
	envelope, err := security.EncryptAgentSecret(publicKey, agentDNSZoneSecretContext(agentID, zoneID, zoneName), []byte(secret))
	if err != nil {
		t.Fatalf("encrypt transfer secret: %v", err)
	}
	cfg := &Config{
		Identity: IdentityConfig{AgentID: agentID},
		Auth:     AuthConfig{InstructionPrivateKey: base64.RawURLEncoding.EncodeToString(privateKey)},
	}
	assignment := AgentDNSZoneAssignment{
		ZoneID: zoneID, ZoneName: zoneName,
		Primaries:     []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(primaryPort))},
		RefreshSecond: 60, RetrySecond: 30, ExpireSecond: 1,
		TransferKey: AgentDNSZoneTransferKey{Name: keyName, Algorithm: mdns.HmacSHA256, Secret: envelope},
	}
	store, err := openAgentDNSStore(t.TempDir())
	if err != nil {
		t.Fatalf("open agent DNS store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.db.Close(); err != nil {
			t.Errorf("close agent DNS store: %v", err)
		}
	})
	if err := syncAgentSecondaryZones(context.Background(), store, cfg, []AgentDNSZoneAssignment{assignment}); err != nil {
		t.Fatalf("perform TSIG secondary transfer: %v", err)
	}

	secondaryPort := reserveAgentDNSPort(t)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(secondaryPort))
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("bind secondary UDP listener: %v", err)
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		_ = udp.Close()
		t.Fatalf("bind secondary TCP listener: %v", err)
	}
	sockets := agentDHCPRelaySockets{dnsUDP: udp, dnsTCP: tcp}
	cfg.DNS = DNSListenerConfig{Enabled: true, Address: "127.0.0.1", Port: secondaryPort}
	var dnsService *reddns.Service
	if err := ensureAgentDNSListener(store, cfg, &sockets, &dnsService); err != nil {
		t.Fatalf("start secondary DNS listener: %v", err)
	}
	t.Cleanup(func() {
		if err := dnsService.Shutdown(); err != nil {
			t.Errorf("stop secondary DNS listener: %v", err)
		}
	})
	query := func() *mdns.Msg {
		t.Helper()
		request := new(mdns.Msg)
		request.SetQuestion("www.example.test.", mdns.TypeA)
		response, _, queryErr := (&mdns.Client{Net: "udp", Timeout: time.Second}).Exchange(request, address)
		if queryErr != nil {
			t.Fatalf("query secondary DNS listener: %v", queryErr)
		}
		return response
	}
	if response := query(); response.Rcode != mdns.RcodeSuccess || !response.Authoritative || len(response.Answer) != 1 {
		t.Fatalf("fresh transferred zone response = %#v", response)
	}
	store.source.mu.RLock()
	expiresAt := store.source.zones[zoneID].lastSuccess.Add(time.Second)
	store.source.mu.RUnlock()
	time.Sleep(time.Until(expiresAt) + 20*time.Millisecond)
	if response := query(); response.Rcode != mdns.RcodeRefused || response.Authoritative || len(response.Answer) != 0 {
		t.Fatalf("expired transferred zone response = %#v; want non-authoritative REFUSED", response)
	}
	if err := syncAgentSecondaryZones(context.Background(), store, cfg, []AgentDNSZoneAssignment{assignment}, zoneID); err != nil {
		t.Fatalf("refresh expired secondary zone: %v", err)
	}
	if response := query(); response.Rcode != mdns.RcodeSuccess || !response.Authoritative || len(response.Answer) != 1 {
		t.Fatalf("refreshed secondary zone response = %#v", response)
	}
}

func reserveAgentDNSPort(t *testing.T) int {
	t.Helper()
	for attempt := 0; attempt < 10; attempt++ {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve TCP DNS port: %v", err)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			if closeErr := udp.Close(); closeErr != nil {
				t.Fatalf("release UDP DNS port: %v", closeErr)
			}
			if closeErr := tcp.Close(); closeErr != nil {
				t.Fatalf("release TCP DNS port: %v", closeErr)
			}
			return port
		}
		if closeErr := tcp.Close(); closeErr != nil {
			t.Fatalf("release TCP DNS port: %v", closeErr)
		}
	}
	t.Fatal("could not reserve a free DNS port")
	return 0
}
