package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestClaimOrgDHCPLeaseUpdatesOwnedForwardRecordsAtomically(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-dns-update", "dhcp-dns-update@example.test")
	org := makeOrg(t, s, "dhcp-dns-update", owner.ID)
	zone, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "example.test.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("ImportZone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	policy := json.RawMessage(fmt.Sprintf(`{"enabled":true,"forward_zone_id":%d,"domain_suffix":"example.test.","ttl":300,"update_forward":true}`, zone.ID))
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	claim := OrgDHCPLease{OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "cid:01ab", Address: "192.0.2.24", Hostname: "host", State: "active", StartsAt: now, ExpiresAt: &expires}
	lease, err := s.ClaimOrgDHCPLease(ctx, claim, now)
	if err != nil {
		t.Fatalf("ClaimOrgDHCPLease: %v", err)
	}
	var address, dhcid string
	if err := s.db.QueryRowContext(ctx, `SELECT rdata FROM records WHERE zone_id = ? AND name = 'host.example.test.' AND type = 'A'`, zone.ID).Scan(&address); err != nil {
		t.Fatalf("read address record: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT rdata FROM records WHERE zone_id = ? AND name = 'host.example.test.' AND type = 'DHCID'`, zone.ID).Scan(&dhcid); err != nil {
		t.Fatalf("read DHCID record: %v", err)
	}
	if address != "192.0.2.24" || dhcid == "" {
		t.Fatalf("forward DNS records = A %q, DHCID %q", address, dhcid)
	}
	renewal := claim
	renewal.Address = "192.0.2.25"
	renewal.Hostname = ""
	renewal.StartsAt = now.Add(time.Minute)
	renewal.ExpiresAt = timePtr(now.Add(2 * time.Hour))
	lease, err = s.ClaimOrgDHCPLease(ctx, renewal, renewal.StartsAt)
	if err != nil {
		t.Fatalf("renew lease without repeating hostname: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT rdata FROM records WHERE zone_id = ? AND name = 'host.example.test.' AND type = 'A'`, zone.ID).Scan(&address); err != nil {
		t.Fatalf("read renewed address record: %v", err)
	}
	if address != "192.0.2.25" {
		t.Fatalf("renewed A record = %q, want 192.0.2.25", address)
	}
	dualStackScope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv6", Subnet: "2001:db8::/64", PoolStart: "2001:db8::20", PoolEnd: "2001:db8::30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("Create IPv6 scope: %v", err)
	}
	v6Claim := claim
	v6Claim.ScopeID = dualStackScope.ID
	v6Claim.Address = "2001:db8::24"
	v6Lease, err := s.ClaimOrgDHCPLease(ctx, v6Claim, now)
	if err != nil {
		t.Fatalf("ClaimOrgDHCPLease IPv6: %v", err)
	}
	lease, err = s.ReleaseOrgDHCPLease(ctx, org.ID, lease.ID)
	if err != nil || lease.State != "released" {
		t.Fatalf("ReleaseOrgDHCPLease = %#v, %v", lease, err)
	}
	var remaining int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'host.example.test.' AND type IN ('A','AAAA','DHCID')`, zone.ID).Scan(&remaining); err != nil {
		t.Fatalf("count DNS records after release: %v", err)
	}
	if remaining != 2 {
		t.Fatalf("DNS records after one lease release = %d, want retained AAAA and shared DHCID", remaining)
	}
	if _, err := s.ReleaseOrgDHCPLease(ctx, org.ID, v6Lease.ID); err != nil {
		t.Fatalf("release IPv6 lease: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'host.example.test.' AND type IN ('A','AAAA','DHCID')`, zone.ID).Scan(&remaining); err != nil {
		t.Fatalf("count DNS records after final release: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("DNS records after all lease releases = %d, want 0", remaining)
	}
	var versions int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM zone_versions WHERE zone_id = ?`, zone.ID).Scan(&versions); err != nil || versions < 2 {
		t.Fatalf("zone version count = %d, error %v; want lease update recorded", versions, err)
	}
}

func TestClaimOrgDHCPLeasePrerequisiteConflictRollsBackLease(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-dns-conflict", "dhcp-dns-conflict@example.test")
	org := makeOrg(t, s, "dhcp-dns-conflict", owner.ID)
	zone, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "example.test.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("ImportZone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	if _, err := s.CreateRecord(ctx, model.Record{OrgID: org.ID, ZoneID: zone.ID, Name: "host.example.test.", Type: "A", Class: "IN", TTL: 300, RData: "192.0.2.99"}); err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}
	policy := json.RawMessage(fmt.Sprintf(`{"enabled":true,"forward_zone_id":%d,"domain_suffix":"example.test.","ttl":300,"update_forward":true}`, zone.ID))
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	claim := OrgDHCPLease{OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "cid:01ab", Address: "192.0.2.24", Hostname: "host", State: "active", StartsAt: now, ExpiresAt: &expires}
	if _, err := s.ClaimOrgDHCPLease(ctx, claim, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("ClaimOrgDHCPLease error = %v, want prerequisite conflict", err)
	}
	var leases int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_dhcp_leases WHERE org_id = ? AND scope_id = ?`, org.ID, scope.ID).Scan(&leases); err != nil {
		t.Fatalf("count leases: %v", err)
	}
	if leases != 0 {
		t.Fatalf("lease rows after prerequisite failure = %d, want 0", leases)
	}
}

func TestClaimOrgDHCPLeaseUpdatesAndCleansOwnedPTR(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-ptr-update", "dhcp-ptr-update@example.test")
	org := makeOrg(t, s, "dhcp-ptr-update", owner.ID)
	forward, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "example.test.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("create forward zone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, forward.ID); err != nil {
		t.Fatalf("verify forward zone: %v", err)
	}
	reverse, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "2.0.192.in-addr.arpa.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("create reverse zone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, reverse.ID); err != nil {
		t.Fatalf("verify reverse zone: %v", err)
	}
	policy := json.RawMessage(fmt.Sprintf(`{"enabled":true,"forward_zone_id":%d,"reverse_zone_id":%d,"domain_suffix":"example.test.","ttl":300,"update_forward":true,"update_reverse":true}`, forward.ID, reverse.ID))
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	lease, err := s.ClaimOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "cid:01ab", Address: "192.0.2.24", Hostname: "host", State: "active", StartsAt: now, ExpiresAt: &expires,
	}, now)
	if err != nil {
		t.Fatalf("ClaimOrgDHCPLease: %v", err)
	}
	var target string
	if err := s.db.QueryRowContext(ctx, `SELECT rdata FROM records WHERE zone_id = ? AND name = '24.2.0.192.in-addr.arpa.' AND type = 'PTR'`, reverse.ID).Scan(&target); err != nil {
		t.Fatalf("read PTR: %v", err)
	}
	if target != "host.example.test." {
		t.Fatalf("PTR target = %q, want host.example.test.", target)
	}
	if _, err := s.CreateRecord(ctx, model.Record{OrgID: org.ID, ZoneID: reverse.ID, Name: "24.2.0.192.in-addr.arpa.", Type: "PTR", Class: "IN", TTL: 300, RData: "other.example.test."}); err != nil {
		t.Fatalf("create unrelated PTR: %v", err)
	}
	if _, err := s.ReleaseOrgDHCPLease(ctx, org.ID, lease.ID); err != nil {
		t.Fatalf("release lease: %v", err)
	}
	var remaining int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = '24.2.0.192.in-addr.arpa.' AND type = 'PTR'`, reverse.ID).Scan(&remaining); err != nil {
		t.Fatalf("count PTR records: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("PTR records after release = %d, want unrelated record preserved", remaining)
	}
}

func TestExpireOrgDHCPLeasesRemovesOwnedDNSInBoundedBatches(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-expiry", "dhcp-expiry@example.test")
	org := makeOrg(t, s, "dhcp-expiry", owner.ID)
	zone, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "expiry.test.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("ImportZone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	policy := json.RawMessage(fmt.Sprintf(`{"enabled":true,"forward_zone_id":%d,"domain_suffix":"expiry.test.","ttl":300,"update_forward":true}`, zone.ID))
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "198.51.100.0/24", PoolStart: "198.51.100.20", PoolEnd: "198.51.100.30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	lease, err := s.ClaimOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "cid:01ab", Address: "198.51.100.24", Hostname: "node", State: "active", StartsAt: now, ExpiresAt: &expires,
	}, now)
	if err != nil {
		t.Fatalf("ClaimOrgDHCPLease: %v", err)
	}
	dualStackScope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv6", Subnet: "2001:db8:1::/64", PoolStart: "2001:db8:1::20", PoolEnd: "2001:db8:1::30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("Create IPv6 scope: %v", err)
	}
	dualStackExpiry := expires
	dualStackLease, err := s.ClaimOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: dualStackScope.ID, ClientIdentifier: "cid:01ab", Address: "2001:db8:1::24", Hostname: "node", State: "active", StartsAt: now, ExpiresAt: &dualStackExpiry,
	}, now)
	if err != nil {
		t.Fatalf("Claim IPv6 lease: %v", err)
	}
	if _, err := s.ExpireOrgDHCPLeases(ctx, now.Add(2*time.Hour), 501); err == nil {
		t.Fatal("ExpireOrgDHCPLeases accepted batch larger than 500")
	}
	count, err := s.ExpireOrgDHCPLeases(ctx, now.Add(2*time.Hour), 2)
	if err != nil || count != 2 {
		t.Fatalf("ExpireOrgDHCPLeases = %d, %v; want both expired leases", count, err)
	}
	lease, err = s.OrgDHCPLease(ctx, org.ID, lease.ID)
	if err != nil || lease.State != "expired" {
		t.Fatalf("expired lease = %#v, %v", lease, err)
	}
	dualStackLease, err = s.OrgDHCPLease(ctx, org.ID, dualStackLease.ID)
	if err != nil || dualStackLease.State != "expired" {
		t.Fatalf("expired IPv6 lease = %#v, %v", dualStackLease, err)
	}
	var remaining int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'node.expiry.test.' AND type IN ('A','AAAA','DHCID')`, zone.ID).Scan(&remaining); err != nil {
		t.Fatalf("count DNS records: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("DNS records after lease expiry = %d, want 0", remaining)
	}
}

func TestConcurrentDHCPNodeClaimsShareScopeAndLeaseState(t *testing.T) {
	ctx := context.Background()
	first := newTestStore(t)
	secondDB, err := database.OpenUsers(config.Database{}, filepath.Dir(first.db.Path()))
	if err != nil {
		t.Fatalf("open second node's users database handle: %v", err)
	}
	t.Cleanup(func() { _ = secondDB.Close() })
	second := New(secondDB)
	owner := makeUser(t, first, "dhcp-cluster", "dhcp-cluster@example.test")
	org := makeOrg(t, first, "dhcp-cluster", owner.ID)
	scope, err := first.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
	})
	if err != nil {
		t.Fatalf("CreateOrgDHCPScope: %v", err)
	}
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	claims := []OrgDHCPLease{
		{OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "node-a-client", Address: "192.0.2.24", State: "active", StartsAt: now, ExpiresAt: &expires},
		{OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "node-b-client", Address: "192.0.2.24", State: "active", StartsAt: now, ExpiresAt: &expires},
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	for i, store := range []*Store{first, second} {
		claim := claims[i]
		go func(store *Store) {
			<-start
			_, claimErr := store.ClaimOrgDHCPLease(ctx, claim, now)
			errs <- claimErr
		}(store)
	}
	close(start)
	firstErr, secondErr := <-errs, <-errs
	if (firstErr == nil) == (secondErr == nil) ||
		firstErr != nil && !errors.Is(firstErr, ErrConflict) ||
		secondErr != nil && !errors.Is(secondErr, ErrConflict) {
		t.Fatalf("concurrent claims returned %v and %v; want one success and one conflict", firstErr, secondErr)
	}
	leases, total, err := second.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != claims[0].Address {
		t.Fatalf("shared lease state = %#v, total %d, error %v; want one authoritative lease", leases, total, err)
	}
	winningClient := leases[0].ClientIdentifier
	failoverClaim := leases[0]
	failoverClaim.StartsAt = now.Add(time.Minute)
	failoverClaim.ExpiresAt = timePtr(now.Add(2 * time.Hour))
	failedOver, err := second.ClaimOrgDHCPLease(ctx, failoverClaim, failoverClaim.StartsAt)
	if err != nil || failedOver.ID != leases[0].ID || failedOver.ClientIdentifier != winningClient || failedOver.Address != leases[0].Address {
		t.Fatalf("claim through second node after failover = %#v, %v; want existing shared lease %#v", failedOver, err, leases[0])
	}
}

func TestConcurrentDHCPNodeClaimsSerializeOnPostgres(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	open := func() *Store {
		db, err := database.Open(config.Database{Type: database.DriverPostgres, URL: dsn}, t.TempDir(), database.UsersDBFile, "users")
		if err != nil {
			t.Fatalf("open PostgreSQL users database: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return New(db)
	}
	first := open()
	if err := database.EnsureUsersSchema(ctx, first.db); err != nil {
		t.Fatalf("ensure PostgreSQL users schema: %v", err)
	}
	second := open()
	ownerName := fmt.Sprintf("dhcp-pg-%d", time.Now().UnixNano())
	owner := makeUser(t, first, ownerName, ownerName+"@example.invalid")
	org, err := first.CreateOrg(ctx, model.Org{Slug: ownerName, Name: ownerName, OwnerID: owner.ID})
	if err != nil {
		t.Fatalf("create PostgreSQL DHCP organization: %v", err)
	}
	t.Cleanup(func() {
		if _, err := first.db.ExecContext(ctx, `DELETE FROM organizations WHERE id = ?`, org.ID); err != nil {
			t.Errorf("delete PostgreSQL DHCP test organization: %v", err)
		}
		if _, err := first.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, owner.ID); err != nil {
			t.Errorf("delete PostgreSQL DHCP test owner: %v", err)
		}
	})
	scope, err := first.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
	})
	if err != nil {
		t.Fatalf("create PostgreSQL DHCP scope: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Hour)
	claims := []OrgDHCPLease{
		{OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "pg-node-a-client", Address: "192.0.2.24", State: "active", StartsAt: now, ExpiresAt: &expires},
		{OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "pg-node-b-client", Address: "192.0.2.24", State: "active", StartsAt: now, ExpiresAt: &expires},
	}
	start := make(chan struct{})
	errs := make(chan error, len(claims))
	for index, store := range []*Store{first, second} {
		claim := claims[index]
		go func(store *Store) {
			<-start
			_, claimErr := store.ClaimOrgDHCPLease(ctx, claim, now)
			errs <- claimErr
		}(store)
	}
	close(start)
	firstErr, secondErr := <-errs, <-errs
	if (firstErr == nil) == (secondErr == nil) ||
		firstErr != nil && !errors.Is(firstErr, ErrConflict) ||
		secondErr != nil && !errors.Is(secondErr, ErrConflict) {
		t.Fatalf("concurrent PostgreSQL claims returned %v and %v; want one success and one conflict", firstErr, secondErr)
	}
	leases, total, err := second.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != claims[0].Address {
		t.Fatalf("PostgreSQL lease state = %#v, total %d, error %v; want one authoritative claim", leases, total, err)
	}
	winner := leases[0]
	winner.StartsAt = now.Add(time.Minute)
	winner.ExpiresAt = timePtr(now.Add(2 * time.Hour))
	failedOver, err := second.ClaimOrgDHCPLease(ctx, winner, winner.StartsAt)
	if err != nil || failedOver.ID != winner.ID || failedOver.ClientIdentifier != winner.ClientIdentifier || failedOver.Address != winner.Address {
		t.Fatalf("PostgreSQL claim through second node = %#v, %v; want existing shared lease %#v", failedOver, err, winner)
	}
}

func TestReverseOnlyDHCPDNSCleanupRemovesOwnedDHCID(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-reverse-only", "dhcp-reverse-only@example.test")
	org := makeOrg(t, s, "dhcp-reverse-only", owner.ID)
	forward, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "example.test.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("create forward zone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, forward.ID); err != nil {
		t.Fatalf("verify forward zone: %v", err)
	}
	reverse, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "2.0.192.in-addr.arpa.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("create reverse zone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, reverse.ID); err != nil {
		t.Fatalf("verify reverse zone: %v", err)
	}
	policy := json.RawMessage(fmt.Sprintf(`{"enabled":true,"forward_zone_id":%d,"reverse_zone_id":%d,"domain_suffix":"example.test.","ttl":300,"update_forward":false,"update_reverse":true}`, forward.ID, reverse.ID))
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("create DHCP scope: %v", err)
	}
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	lease, err := s.ClaimOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "cid:01ab", Address: "192.0.2.24", Hostname: "node", State: "active", StartsAt: now, ExpiresAt: &expires,
	}, now)
	if err != nil {
		t.Fatalf("claim DHCP lease: %v", err)
	}
	if _, err := s.CreateRecord(ctx, model.Record{
		OrgID: org.ID, ZoneID: forward.ID, Name: "node.example.test.", Type: "A", Class: "IN", TTL: 300, RData: "192.0.2.24",
	}); err != nil {
		t.Fatalf("create manually managed A record: %v", err)
	}
	var dhcidCount, ptrCount, addressCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'node.example.test.' AND type = 'DHCID'`, forward.ID).Scan(&dhcidCount); err != nil {
		t.Fatalf("count forward DHCID records: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = '24.2.0.192.in-addr.arpa.' AND type = 'PTR'`, reverse.ID).Scan(&ptrCount); err != nil {
		t.Fatalf("count PTR records: %v", err)
	}
	if dhcidCount != 1 || ptrCount != 1 {
		t.Fatalf("reverse-only DNS records after claim = DHCID %d PTR %d, want one each", dhcidCount, ptrCount)
	}
	if _, err := s.ReleaseOrgDHCPLease(ctx, org.ID, lease.ID); err != nil {
		t.Fatalf("release DHCP lease: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'node.example.test.' AND type = 'DHCID'`, forward.ID).Scan(&dhcidCount); err != nil {
		t.Fatalf("count DHCID records after release: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = '24.2.0.192.in-addr.arpa.' AND type = 'PTR'`, reverse.ID).Scan(&ptrCount); err != nil {
		t.Fatalf("count PTR records after release: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'node.example.test.' AND type = 'A'`, forward.ID).Scan(&addressCount); err != nil {
		t.Fatalf("count manually managed A records after release: %v", err)
	}
	if dhcidCount != 0 || ptrCount != 0 || addressCount != 1 {
		t.Fatalf("reverse-only DNS records after release = DHCID %d PTR %d A %d, want DHCID/PTR removed and manual A retained", dhcidCount, ptrCount, addressCount)
	}
}

func TestDiscoverOfferPreservesAnExistingActiveLease(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "dhcp-discover-active", "dhcp-discover-active@example.test")
	org := makeOrg(t, s, "dhcp-discover-active", owner.ID)
	zone, err := s.ImportZone(ctx, model.Zone{OrgID: org.ID, Name: "example.test.", Kind: "primary", SerialPolicy: "increment", DefaultTTL: 300}, nil)
	if err != nil {
		t.Fatalf("create forward zone: %v", err)
	}
	if err := s.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("verify forward zone: %v", err)
	}
	policy := json.RawMessage(fmt.Sprintf(`{"enabled":true,"forward_zone_id":%d,"domain_suffix":"example.test.","ttl":300,"update_forward":true}`, zone.ID))
	scope, err := s.CreateOrgDHCPScope(ctx, OrgDHCPScope{
		OrgID: org.ID, Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30", DNSUpdatePolicy: policy,
	})
	if err != nil {
		t.Fatalf("create DHCP scope: %v", err)
	}
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	activeExpiry := now.Add(time.Hour)
	active, err := s.ClaimOrgDHCPLease(ctx, OrgDHCPLease{
		OrgID: org.ID, ScopeID: scope.ID, ClientIdentifier: "cid:01ab", Address: "192.0.2.24", Hostname: "node", State: "active", StartsAt: now, ExpiresAt: &activeExpiry,
	}, now)
	if err != nil {
		t.Fatalf("claim active DHCP lease: %v", err)
	}
	offerAt := now.Add(30 * time.Minute)
	offerExpiry := offerAt.Add(10 * time.Minute)
	offer := active
	offer.State = "offered"
	offer.StartsAt = offerAt
	offer.ExpiresAt = &offerExpiry
	claimed, err := s.ClaimOrgDHCPLease(ctx, offer, offerAt)
	if err != nil {
		t.Fatalf("reuse active lease for DHCP offer: %v", err)
	}
	if claimed.State != "active" || !claimed.StartsAt.Equal(active.StartsAt) || claimed.ExpiresAt == nil || !claimed.ExpiresAt.Equal(activeExpiry) {
		t.Fatalf("DHCP offer changed active lease to %#v; expected its original active binding and expiry", claimed)
	}
	count, err := s.ExpireOrgDHCPLeases(ctx, activeExpiry.Add(time.Second), 1)
	if err != nil || count != 1 {
		t.Fatalf("expire preserved active lease = %d, %v; want one expired lease", count, err)
	}
	expired, err := s.OrgDHCPLease(ctx, org.ID, active.ID)
	if err != nil || expired.State != "expired" {
		t.Fatalf("lease after its original expiry = %#v, %v", expired, err)
	}
	var remaining int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE zone_id = ? AND name = 'node.example.test.' AND type IN ('A','DHCID')`, zone.ID).Scan(&remaining); err != nil {
		t.Fatalf("count DNS records after preserved lease expiry: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("DNS records after preserved lease expiry = %d, want 0", remaining)
	}
}
