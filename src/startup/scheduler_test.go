package startup

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/server/model"
)

func noopHandler(context.Context) error { return nil }

// Built-in task registration must use PART 19's global/local classification
// so global tasks acquire a cluster lock and local tasks run on every node.
func TestConfiguredTaskUsesGlobalTaskClassification(t *testing.T) {
	defaults := config.DefaultConfig().Server.Scheduler.Tasks
	globalTasks := []string{
		"ssl_renewal", "geoip_update", "blocklist_update",
		"cve_update", "backup_daily", "update_check", "privacy_request_worker",
		"cluster_prune", "dhcp_lease_expiry", "dns_secondary_sync", "dns_root_hints_refresh", "dnssec_integrity",
	}
	for _, name := range globalTasks {
		task := configuredTask(name, defaults[name], noopHandler)
		if !task.ClusterAware {
			t.Errorf("configuredTask(%q).ClusterAware = false, want true", name)
		}
		if err := scheduler.New(nil, "node-a", time.UTC, time.Hour, nil, nil).Register(task); err != nil {
			t.Errorf("Register(%q): %v", name, err)
		}
	}

	localTasks := []string{
		"session_cleanup", "token_cleanup", "privacy_request_cleanup", "log_rotation",
		"healthcheck_self", "health_probe", "database_check", "disk_check", "tor_health", "cluster_heartbeat",
		"custom_domain_ssl_renewal",
	}
	for _, name := range localTasks {
		task := configuredTask(name, defaults[name], noopHandler)
		if task.ClusterAware {
			t.Errorf("configuredTask(%q).ClusterAware = true, want false", name)
		}
		if err := scheduler.New(nil, "node-a", time.UTC, time.Hour, nil, nil).Register(task); err != nil {
			t.Errorf("Register(%q): %v", name, err)
		}
	}
}

func TestParentDSMatchesPublishedKSKAndCSK(t *testing.T) {
	key := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET},
		Flags: 257, Protocol: 3, Algorithm: mdns.ED25519, PublicKey: "AQID",
	}
	ds := key.ToDS(mdns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}
	material := model.DNSSECKey{Role: "KSK", Algorithm: key.Algorithm, Flags: key.Flags, PublicKey: key.PublicKey, State: "published"}
	if !parentDSMatches("example.test.", []model.DNSSECKey{material}, []*mdns.DS{ds}) {
		t.Fatal("published KSK DS did not match")
	}
	material.State = "retired"
	if parentDSMatches("example.test.", []model.DNSSECKey{material}, []*mdns.DS{ds}) {
		t.Fatal("retired key matched parent DS")
	}
	material.State = "active"
	wrong := *ds
	wrong.Digest = strings.Repeat("0", len(ds.Digest))
	if parentDSMatches("example.test.", []model.DNSSECKey{material}, []*mdns.DS{&wrong}) {
		t.Fatal("unrelated parent DS matched")
	}
}

func TestParentDSReferencedKeyIDsTracksTheExactKSKAndCSK(t *testing.T) {
	oldDNSKEY := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET},
		Flags: 257, Protocol: 3, Algorithm: mdns.ED25519, PublicKey: "AQID",
	}
	newDNSKEY := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET},
		Flags: 257, Protocol: 3, Algorithm: mdns.ED25519, PublicKey: "BAUG",
	}
	oldDS, newDS := oldDNSKEY.ToDS(mdns.SHA256), newDNSKEY.ToDS(mdns.SHA256)
	if oldDS == nil || newDS == nil {
		t.Fatal("ToDS returned nil")
	}
	keys := []model.DNSSECKey{
		{ID: 11, Role: "ksk", Algorithm: oldDNSKEY.Algorithm, Flags: oldDNSKEY.Flags, PublicKey: oldDNSKEY.PublicKey, State: "active"},
		{ID: 12, PreviousKeyID: 11, Role: "ksk", Algorithm: newDNSKEY.Algorithm, Flags: newDNSKEY.Flags, PublicKey: newDNSKEY.PublicKey, State: "published"},
	}
	for _, test := range []struct {
		name string
		ds   []*mdns.DS
		want map[int64]bool
	}{
		{name: "previous DS only", ds: []*mdns.DS{oldDS}, want: map[int64]bool{11: true}},
		{name: "replacement DS only", ds: []*mdns.DS{newDS}, want: map[int64]bool{12: true}},
		{name: "overlapping DS records", ds: []*mdns.DS{oldDS, newDS}, want: map[int64]bool{11: true, 12: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := parentDSReferencedKeyIDs("example.test.", keys, test.ds); len(got) != len(test.want) || got[11] != test.want[11] || got[12] != test.want[12] {
				t.Fatalf("parentDSReferencedKeyIDs() = %v, want %v", got, test.want)
			}
		})
	}
	keys[1].State = "retired"
	if got := parentDSReferencedKeyIDs("example.test.", keys, []*mdns.DS{oldDS, newDS}); len(got) != 1 || !got[11] {
		t.Fatalf("retired replacement DS references = %v; want only previous key", got)
	}
}

func TestParentDSMismatchNeedsAtLeastOneExpectedDigestAndNoUnknownDS(t *testing.T) {
	key := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET},
		Flags: 257, Protocol: 3, Algorithm: mdns.ED25519, PublicKey: "AQID",
	}
	ds := key.ToDS(mdns.SHA256)
	material := model.DNSSECKey{Role: "CSK", Algorithm: key.Algorithm, Flags: key.Flags, PublicKey: key.PublicKey, State: "active"}
	if parentDSMatches("example.test.", []model.DNSSECKey{material}, nil) {
		t.Fatal("missing parent DS matched")
	}
	extra := *ds
	extra.KeyTag++
	if parentDSMatches("example.test.", []model.DNSSECKey{material}, []*mdns.DS{ds, &extra}) {
		t.Fatal("stale unrelated parent DS was accepted")
	}
}

func TestEarliestSOARRSIGExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	response := new(mdns.Msg)
	response.Answer = []mdns.RR{
		&mdns.RRSIG{Hdr: mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeRRSIG, Class: mdns.ClassINET}, TypeCovered: mdns.TypeSOA, Expiration: uint32(now.Add(8 * time.Hour).Unix())},
		&mdns.RRSIG{Hdr: mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeRRSIG, Class: mdns.ClassINET}, TypeCovered: mdns.TypeSOA, Expiration: uint32(now.Add(4 * time.Hour).Unix())},
		&mdns.RRSIG{Hdr: mdns.RR_Header{Name: "www.example.test.", Rrtype: mdns.TypeRRSIG, Class: mdns.ClassINET}, TypeCovered: mdns.TypeSOA, Expiration: uint32(now.Add(time.Hour).Unix())},
	}
	got, err := earliestSOARRSIGExpiry(response, "example.test.")
	if err != nil || !got.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("earliestSOARRSIGExpiry = %s, %v; want %s", got, err, now.Add(4*time.Hour))
	}
	if _, err := earliestSOARRSIGExpiry(&mdns.Msg{}, "example.test."); err == nil {
		t.Fatal("missing SOA RRSIG was accepted")
	}
}

func TestDNSSecondarySyncTaskRunsEveryMinuteByDefault(t *testing.T) {
	task, ok := config.DefaultConfig().Server.Scheduler.Tasks["dns_secondary_sync"]
	if !ok || !task.Enabled || task.Schedule != "@every 1m" {
		t.Fatalf("dns_secondary_sync default = %+v, present=%t; want enabled every minute", task, ok)
	}
	if !scheduler.IsGlobalTask("dns_secondary_sync") {
		t.Fatal("dns_secondary_sync must have one cluster-wide owner")
	}
	dnssecTask, ok := config.DefaultConfig().Server.Scheduler.Tasks["dnssec_integrity"]
	if !ok || !dnssecTask.Enabled || dnssecTask.Schedule != "@every 1h" {
		t.Fatalf("dnssec_integrity default = %+v, present=%t; want enabled hourly task", dnssecTask, ok)
	}
	if !scheduler.IsGlobalTask("dnssec_integrity") {
		t.Fatal("dnssec_integrity must have one cluster-wide owner")
	}
	rootHintsTask, ok := config.DefaultConfig().Server.Scheduler.Tasks["dns_root_hints_refresh"]
	if !ok || !rootHintsTask.Enabled || rootHintsTask.Schedule != "@every 5m" {
		t.Fatalf("dns_root_hints_refresh default = %+v, present=%t; want enabled five-minute due/retry checks", rootHintsTask, ok)
	}
	if !scheduler.IsGlobalTask("dns_root_hints_refresh") {
		t.Fatal("dns_root_hints_refresh must have one cluster-wide owner")
	}
}

func TestDHCPLeaseExpiryTaskRunsEveryMinuteByDefault(t *testing.T) {
	task, ok := config.DefaultConfig().Server.Scheduler.Tasks["dhcp_lease_expiry"]
	if !ok || !task.Enabled || task.Schedule != "@every 1m" {
		t.Fatalf("dhcp_lease_expiry default = %+v, present=%t; want enabled every minute", task, ok)
	}
	if !scheduler.IsGlobalTask("dhcp_lease_expiry") {
		t.Fatal("dhcp_lease_expiry must have one cluster-wide owner")
	}
}

// The daily 03:00 cron expression must resolve to 03:00 in the configured
// timezone, which is the concrete guarantee PART 15's renewal check relies on.
func TestSSLRenewalScheduleFiresAtThree(t *testing.T) {
	tasks := config.DefaultConfig().Server.Scheduler.Tasks
	parsed, err := scheduler.ParseSchedule(tasks["ssl_renewal"].Schedule)
	if err != nil {
		t.Fatalf("ParseSchedule: %v", err)
	}

	next, err := parsed.Next(time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC), time.UTC)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	want := time.Date(2026, 8, 26, 3, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next ssl_renewal run = %s, want %s", next, want)
	}
}

func TestConfiguredTaskRejectsInvalidSchedule(t *testing.T) {
	task := configuredTask("ssl_renewal", config.SchedulerTask{
		Schedule: "not a cron expression",
		Enabled:  true,
	}, noopHandler)
	if err := scheduler.New(nil, "node-a", time.UTC, time.Hour, nil, nil).Register(task); err == nil {
		t.Fatal("expected an invalid schedule to be rejected")
	}
}

func TestHealthProbeRefreshesRegisteredDependenciesBeforeSnapshot(t *testing.T) {
	const checkKey = "scheduler_refresh_dependency"
	health.Unregister(checkKey)
	t.Cleanup(func() { health.Unregister(checkKey) })
	if err := health.Register(checkKey, false, func() string { return health.CheckOK }); err != nil {
		t.Fatalf("Register health check: %v", err)
	}
	var snapshotValue string
	refreshHealthSnapshot(context.Background(), func(context.Context) {
		for _, check := range health.RegisteredChecks() {
			if check.Key == checkKey {
				snapshotValue = check.Value
				return
			}
		}
	})
	if snapshotValue != health.CheckOK {
		t.Fatalf("snapshot observed health check %q, want %q", snapshotValue, health.CheckOK)
	}
}

func TestTokenCleanupRemovesUsedAndExpiredAuthChallenges(t *testing.T) {
	db, err := database.Open(config.Database{Type: database.DriverSQLite}, t.TempDir(), database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("Open users DB: %v", err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := database.EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	now := time.Now().UTC()
	unix := now.Unix()
	for id := int64(1); id <= 4; id++ {
		if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (?, ?, ?, 'hash')`, id, fmt.Sprintf("user-%d", id), fmt.Sprintf("user-%d@example.test", id)); err != nil {
			t.Fatalf("insert user %d: %v", id, err)
		}
	}
	for _, retention := range []time.Time{now.Add(-time.Second), now.Add(time.Hour)} {
		if _, err := db.Exec(`INSERT INTO query_logs (client_ip, transport, qname, qtype, retention_until)
			VALUES ('192.0.2.0/24', 'do53', 'example.test.', 'A', ?)`, database.FormatTime(retention)); err != nil {
			t.Fatalf("insert query log: %v", err)
		}
	}
	for _, row := range []struct {
		userID int64
		expiry time.Time
	}{
		{userID: 1, expiry: now.Add(-time.Minute)},
		{userID: 2, expiry: now.Add(time.Minute)},
	} {
		if _, err := db.Exec(`INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at) VALUES ('user', ?, 'enc:v1:encrypted', 'pending_setup', ?)`, row.userID, row.expiry.Unix()); err != nil {
			t.Fatalf("insert pending TOTP for user %d: %v", row.userID, err)
		}
		if _, err := db.Exec(`INSERT INTO passkeys (user_id, credential_id, public_key, confirmed, pending_expires_at) VALUES (?, ?, 'public-key', 0, ?)`, row.userID+2, fmt.Sprintf("credential-%d", row.userID), database.FormatTime(row.expiry)); err != nil {
			t.Fatalf("insert pending passkey for user %d: %v", row.userID+2, err)
		}
	}
	for _, row := range []struct {
		id     string
		expiry int64
		used   any
	}{
		{id: "challenge-expired", expiry: unix - 1},
		{id: "challenge-used", expiry: unix + 600, used: unix - 1},
		{id: "challenge-live", expiry: unix + 600},
	} {
		if _, err := db.Exec(`INSERT INTO webauthn_challenges
			(id, purpose, challenge, rp_id, origin, session_data, expires_at, used_at)
			VALUES (?, 'login', 'c', 'example.test', 'https://example.test', '{}', ?, ?)`, row.id, row.expiry, row.used); err != nil {
			t.Fatalf("insert challenge %q: %v", row.id, err)
		}
		if _, err := db.Exec(`INSERT INTO reauth_proofs (id, user_id, binding, expires_at, used_at)
			VALUES (?, 1, 'binding', ?, ?)`, row.id, row.expiry, row.used); err != nil {
			t.Fatalf("insert proof %q: %v", row.id, err)
		}
		if _, err := db.Exec(`INSERT INTO recovery_acknowledgements
			(id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at, used_at)
			VALUES (?, 'user', 1, 'totp', 'credential', 'set', ?, ?)`, row.id, row.expiry, row.used); err != nil {
			t.Fatalf("insert recovery acknowledgement %q: %v", row.id, err)
		}
	}
	for _, row := range []struct {
		setID   string
		state   string
		created int64
	}{
		{setID: "pending-expired", state: "pending_ack", created: unix - 901},
		{setID: "pending-live", state: "pending_ack", created: unix - 14*60},
		{setID: "active-old", state: "active", created: unix - 3600},
	} {
		if _, err := db.Exec(`INSERT INTO recovery_keys
			(user_type, user_id, set_id, key_hash, state, created_at)
			VALUES ('user', 1, ?, ?, ?, ?)`, row.setID, "hash-"+row.setID, row.state, row.created); err != nil {
			t.Fatalf("insert recovery key set %q: %v", row.setID, err)
		}
	}
	for _, row := range []struct {
		id      string
		expires int64
	}{
		{id: strings.Repeat("a", 64), expires: unix - 1},
		{id: strings.Repeat("b", 64), expires: unix + 600},
	} {
		if _, err := db.Exec(`INSERT INTO delivery_views (id_hash, owner_type, owner_id, value_enc, page_path, expires_at) VALUES (?, 'admin', 1, 'v1:ciphertext', '/server/admin/nodes/add', ?)`, row.id, row.expires); err != nil {
			t.Fatalf("insert delivery view %q: %v", row.id, err)
		}
	}
	server := &Server{UsersDB: db, ServerDB: db}
	if err := server.cleanupExpiredTokens(ctx); err != nil {
		t.Fatalf("cleanupExpiredTokens: %v", err)
	}
	var queryLogs int
	if err := db.QueryRow(`SELECT COUNT(*) FROM query_logs`).Scan(&queryLogs); err != nil {
		t.Fatalf("count query logs: %v", err)
	}
	if queryLogs != 1 {
		t.Errorf("query log rows = %d, want only the retained row", queryLogs)
	}
	var deliveryViews int
	if err := db.QueryRow(`SELECT COUNT(*) FROM delivery_views`).Scan(&deliveryViews); err != nil {
		t.Fatalf("count delivery views: %v", err)
	}
	if deliveryViews != 1 {
		t.Errorf("delivery view rows = %d, want only the live row", deliveryViews)
	}
	for _, table := range []string{"webauthn_challenges", "reauth_proofs", "recovery_acknowledgements"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("%s rows = %d, want only the live row", table, count)
		}
	}
	var recoverySets int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&recoverySets); err != nil {
		t.Fatalf("count recovery keys: %v", err)
	}
	if recoverySets != 2 {
		t.Errorf("recovery key rows = %d, want live pending and active rows only", recoverySets)
	}
	var expiredSet int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys WHERE set_id = 'pending-expired'`).Scan(&expiredSet); err != nil {
		t.Fatalf("count expired recovery key set: %v", err)
	}
	if expiredSet != 0 {
		t.Errorf("expired pending recovery key rows = %d, want 0", expiredSet)
	}
	for _, check := range []struct {
		table string
		id    int64
	}{{table: "totp_secrets", id: 1}, {table: "passkeys", id: 3}} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM `+check.table+` WHERE user_id = ?`, check.id).Scan(&count); err != nil {
			t.Fatalf("count pending %s: %v", check.table, err)
		}
		if count != 0 {
			t.Errorf("expired pending %s rows = %d, want 0", check.table, count)
		}
	}
	var pendingTOTP, pendingPasskey int
	if err := db.QueryRow(`SELECT COUNT(*) FROM totp_secrets`).Scan(&pendingTOTP); err != nil {
		t.Fatalf("count live TOTP: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM passkeys`).Scan(&pendingPasskey); err != nil {
		t.Fatalf("count live passkeys: %v", err)
	}
	if pendingTOTP != 1 || pendingPasskey != 1 {
		t.Errorf("live pending credentials = TOTP:%d passkeys:%d, want one each", pendingTOTP, pendingPasskey)
	}
}
