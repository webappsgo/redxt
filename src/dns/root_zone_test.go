package dns

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestRootZoneLiveICANNAxfr(t *testing.T) {
	if os.Getenv("REDXT_TEST_ROOT_AXFR") != "1" {
		t.Skip("set REDXT_TEST_ROOT_AXFR=1 to verify the live ICANN root transfer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	zone, err := fetchAndValidateRootZone(ctx, DefaultRootTrustAnchors(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(zone.Records) == 0 || zone.SOA == nil || !time.Now().Before(zone.Expires) {
		t.Fatalf("live ICANN root snapshot is invalid: records=%d soa=%v expires=%s", len(zone.Records), zone.SOA, zone.Expires)
	}
	request := new(mdns.Msg)
	request.SetQuestion("com.", mdns.TypeNS)
	response, ok := zone.exchange(request, time.Now().UTC())
	if !ok || response.Authoritative || len(response.Ns) == 0 {
		t.Fatalf("live ICANN root TLD lookup = (%v, %t), want a nonauthoritative referral", response, ok)
	}
}

func TestValidateRootZoneAuthenticatesTransferAndUsesSOATimers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	zone, anchors, records := signedTestRootZone(t, now)
	validated, err := validateRootZone(records, anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	if validated.SOA.Serial != zone.Serial || !validated.Expires.Equal(now.Add(time.Duration(zone.Expire)*time.Second)) {
		t.Fatalf("validated root SOA/timer = (%d, %s), want (%d, %s)", validated.SOA.Serial, validated.Expires, zone.Serial, now.Add(time.Duration(zone.Expire)*time.Second))
	}

	question := new(mdns.Msg)
	question.SetQuestion("com.", mdns.TypeNS)
	response, ok := validated.exchange(question, now)
	if !ok || response.Authoritative || len(response.Ns) == 0 {
		t.Fatalf("root-zone TLD lookup = (%v, %t), want a referral", response, ok)
	}
	if _, ok := response.Ns[0].(*mdns.NS); !ok {
		t.Fatalf("root-zone referral record = %T, want NS", response.Ns[0])
	}
	if len(response.Extra) == 0 {
		t.Fatal("root-zone referral did not include in-bailiwick glue")
	}
}

func TestValidateRootZoneRejectsTamperedSignedRRset(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, anchors, records := signedTestRootZone(t, now)
	for _, record := range records {
		if ds, ok := record.(*mdns.DS); ok && mdns.CanonicalName(ds.Hdr.Name) == "com." {
			ds.Digest = strings.Repeat("0", len(ds.Digest))
			break
		}
	}
	if _, err := validateRootZone(records, anchors, now); err == nil {
		t.Fatal("root transfer accepted a modified, signed glue RRset")
	}
}

func TestRootZoneStopsServingAtSOAExpire(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, anchors, records := signedTestRootZone(t, now)
	zone, err := validateRootZone(records, anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	question := new(mdns.Msg)
	question.SetQuestion("com.", mdns.TypeNS)
	if _, ok := zone.exchange(question, zone.Expires); ok {
		t.Fatal("expired root-zone copy was served")
	}
}

func TestIterativeResolverUsesLocalRootZoneAndFallsBackAfterExpire(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, anchors, records := signedTestRootZone(t, now)
	zone, err := validateRootZone(records, anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewRootHintsManager()
	manager.rootZone = zone
	currentTime := now
	manager.now = func() time.Time { return currentTime }
	resolver := NewIterativeResolver(manager)
	upstreamCalls := 0
	resolver.exchange = func(_ context.Context, request *mdns.Msg, _ netip.Addr) (*mdns.Msg, error) {
		upstreamCalls++
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		response.Answer = []mdns.RR{mdns.Copy(records[0])}
		return response, nil
	}
	question := mdns.Question{Name: "com.", Qtype: mdns.TypeNS, Qclass: mdns.ClassINET}
	state := &recursiveResolutionState{}
	response, err := resolver.exchangeServers(context.Background(), state, question, rootHintAddresses(manager.Servers()))
	if err != nil {
		t.Fatal(err)
	}
	if response.Authoritative || len(response.Ns) == 0 || upstreamCalls != 0 {
		t.Fatalf("active local root exchange = (AA=%t, authority=%d, upstream=%d), want a local referral", response.Authoritative, len(response.Ns), upstreamCalls)
	}
	manager.refreshMu.Lock()
	currentTime = zone.Expires
	response, err = resolver.exchangeServers(context.Background(), state, question, rootHintAddresses(manager.Servers()))
	manager.refreshMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !response.Authoritative || upstreamCalls != 1 {
		t.Fatalf("expired local root exchange = (AA=%t, upstream=%d), want public-root fallback", response.Authoritative, upstreamCalls)
	}
}

func TestRootZoneRefreshUsesSOATimersAndThrottlesFailedTransfers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, anchors, records := signedTestRootZone(t, now)
	zone, err := validateRootZone(records, anchors, now)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewRootHintsManager()
	manager.now = func() time.Time { return now }
	calls := 0
	manager.fetchRootZone = func(context.Context) (*RootZone, error) {
		calls++
		return zone, nil
	}
	if err := manager.refreshRootZoneIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("initial root-zone refresh calls = %d, want 1", calls)
	}
	now = zone.Refreshed.Add(time.Duration(zone.SOA.Refresh-1) * time.Second)
	if err := manager.refreshRootZoneIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("root zone refreshed before its SOA refresh timer: calls=%d", calls)
	}
	now = zone.Refreshed.Add(time.Duration(zone.SOA.Refresh) * time.Second)
	manager.fetchRootZone = func(context.Context) (*RootZone, error) {
		calls++
		return nil, errors.New("transfer unavailable")
	}
	if err := manager.refreshRootZoneIfDue(context.Background()); err == nil {
		t.Fatal("due root-zone refresh hid its transfer failure")
	}
	if err := manager.refreshRootZoneIfDue(context.Background()); err != nil {
		t.Fatalf("retry throttle returned an error: %v", err)
	}
	if calls != 2 || !manager.rootZoneRetryAt.Equal(now.Add(time.Duration(zone.SOA.Retry)*time.Second)) {
		t.Fatalf("failed root-zone retry state = (calls=%d, retry=%s)", calls, manager.rootZoneRetryAt)
	}
}

func signedTestRootZone(t *testing.T, now time.Time) (*mdns.SOA, []*mdns.DS, []mdns.RR) {
	t.Helper()
	key, signer := dnssecValidationKey(t, ".")
	key.Hdr.Ttl = 3600
	childKey, _ := dnssecValidationKey(t, "com.")
	soaRecord, err := mdns.NewRR(". 3600 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026121701 3600 600 86400 900")
	if err != nil {
		t.Fatal(err)
	}
	soa := soaRecord.(*mdns.SOA)
	nsRecord, err := mdns.NewRR(". 3600 IN NS a.root-servers.net.")
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := mdns.NewRR("com. 172800 IN NS ns.com.")
	if err != nil {
		t.Fatal(err)
	}
	glue, err := mdns.NewRR("ns.com. 172800 IN A 192.0.2.53")
	if err != nil {
		t.Fatal(err)
	}
	ds := childKey.ToDS(mdns.SHA256)
	sets := [][]mdns.RR{{soa}, {nsRecord}, {key}, {ds}}
	var records []mdns.RR
	for _, rrset := range sets {
		records = append(records, rrset...)
		signature := dnssecValidationSignature(t, signer, key, rrset, now.Add(-time.Minute), now.Add(24*time.Hour))
		records = append(records, signature)
	}
	records = append(records, delegation)
	records = append(records, glue)
	records = append(records, mdns.Copy(soa))
	return soa, []*mdns.DS{key.ToDS(mdns.SHA256)}, records
}
