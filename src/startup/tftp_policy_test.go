package startup

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
)

func TestActiveAgentTFTPAddressesAreHeartbeatBounded(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, agent := range []struct {
		id, ip, networks, publics string
		tokenID                   int
		lastSeen                  time.Time
		connected                 bool
		revoked                   bool
	}{
		{id: "active", ip: "1.1.1.1", networks: `["192.168.2.10","2001:db8:2::10","127.0.0.1"]`, publics: `["8.8.8.8","2606:4700:4700::1111"]`, tokenID: 1, lastSeen: now, connected: true},
		{id: "stale", ip: "9.9.9.9", networks: `["192.168.3.10"]`, publics: `[]`, tokenID: 2, lastSeen: now.Add(-2 * time.Minute), connected: true},
		{id: "pending", ip: "4.2.2.2", networks: `["192.168.5.10"]`, publics: `[]`, tokenID: 3, lastSeen: now, connected: false},
		{id: "revoked", ip: "7.7.7.7", networks: `["192.168.7.10"]`, publics: `[]`, tokenID: 4, lastSeen: now, connected: true, revoked: true},
	} {
		var connectedAt any
		if agent.connected {
			connectedAt = database.FormatTime(agent.lastSeen.Add(-time.Minute))
		}
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
			`INSERT INTO agents (id,name,scope,owner_id,token_id,ip_address,network_addresses,public_addresses,connected_at,last_seen_at)
			 VALUES (?,?,'admin','1',?,?,?,?,?,?)`, agent.id, agent.id, agent.tokenID, agent.ip, agent.networks, agent.publics, connectedAt, database.FormatTime(agent.lastSeen)); err != nil {
			t.Fatalf("insert agent %s: %v", agent.id, err)
		}
		var revokedAt any
		if agent.revoked {
			revokedAt = database.FormatTime(now.Add(-time.Minute))
		}
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
			`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,scope,agent_id,revoked_at)
			 VALUES (?,'admin',1,?,?,?,'agent',?,?)`, agent.tokenID, "agent:"+agent.id, "hash:"+agent.id, "adm_", agent.id, revokedAt); err != nil {
			t.Fatalf("insert agent token %s: %v", agent.id, err)
		}
	}
	addresses, err := activeAgentTFTPAddresses(ctx, db, db, now)
	if err != nil {
		t.Fatalf("activeAgentTFTPAddresses: %v", err)
	}
	base, err := tftpservice.ParseSourcePolicy([]string{"192.168.4.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := tftpservice.WithExpiringAddresses(base, addresses)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"1.1.1.1", "192.168.2.10", "2001:db8:2::10", "192.168.4.7"} {
		if !policy.Allows(net.ParseIP(address)) {
			t.Errorf("effective TFTP policy rejected %s", address)
		}
	}
	for _, address := range []string{"9.9.9.9", "192.168.3.10", "4.2.2.2", "192.168.5.10", "7.7.7.7", "192.168.7.10", "127.0.0.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if policy.Allows(net.ParseIP(address)) {
			t.Errorf("effective TFTP policy allowed stale, pending, or loopback address %s", address)
		}
	}
}

func TestActiveRelayClientCIDRsRemainBoundToAgentSiteAndInterface(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	usersDB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("Open users DB: %v", err)
	}
	defer func() { _ = usersDB.Close() }()
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := usersDB.ExecContext(ctx, `INSERT INTO users (id,username,email,password_hash) VALUES (1,'owner','owner@example.test','hash')`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if _, err := usersDB.ExecContext(ctx, `INSERT INTO organizations (id,slug,name,owner_id) VALUES (1,'relay-org','Relay Org',1)`); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for index, id := range []string{"agent-a", "agent-b", "foreign-agent", "stale-agent"} {
		ownerID := "1"
		if id == "foreign-agent" {
			ownerID = "2"
		}
		seenAt := now
		connectedAt := now.Add(-time.Minute)
		if id == "stale-agent" {
			seenAt = now.Add(-2 * time.Minute)
		}
		if _, err := serverDB.ExecContext(ctx,
			`INSERT INTO agents (id,name,scope,owner_id,token_id,status,connected_at,last_seen_at) VALUES (?,?,'org',?,?,'online',?,?)`,
			id, id, ownerID, index+1, database.FormatTime(connectedAt), database.FormatTime(seenAt)); err != nil {
			t.Fatalf("insert agent %s: %v", id, err)
		}
		if _, err := usersDB.ExecContext(ctx,
			`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,scope,agent_id) VALUES (?,'org',1,?,?,?,'agent',?)`,
			index+1, "agent:"+id, "hash:"+id, "org_", id); err != nil {
			t.Fatalf("insert agent token %s: %v", id, err)
		}
	}
	relay := `{"assignments":[{"agent_id":"agent-a","site_id":"site-a","interface_name":"eth0"},{"agent_id":"agent-b","site_id":"site-b","interface_name":"eth1"},{"agent_id":"foreign-agent","site_id":"site-c","interface_name":"eth2"},{"agent_id":"stale-agent","site_id":"site-d","interface_name":"eth3"}]}`
	if _, err := usersDB.ExecContext(ctx,
		`INSERT INTO org_dhcp_scopes (org_id,family,subnet,pool_start,pool_end,relay) VALUES (1,'ipv4','192.168.10.0/24','192.168.10.20','192.168.10.80',?)`, relay); err != nil {
		t.Fatalf("insert DHCP scope: %v", err)
	}
	networks, err := activeAgentTFTPClientNetworks(ctx, serverDB, usersDB, now)
	if err != nil {
		t.Fatalf("activeAgentTFTPClientNetworks: %v", err)
	}
	if len(networks) != 2 {
		t.Fatalf("active relay networks = %#v, want only the two owner's fresh site/interface assignments", networks)
	}
	policy, err := tftpservice.WithExpiringNetworks(tftpservice.DefaultSourcePolicy(), networks)
	if err != nil {
		t.Fatalf("WithExpiringNetworks: %v", err)
	}
	if !policy.Allows(net.ParseIP("192.168.10.33")) {
		t.Fatal("active relay client CIDR was not added to the TFTP policy")
	}
	if networks[0].SiteID == networks[1].SiteID || networks[0].InterfaceName == networks[1].InterfaceName {
		t.Fatalf("identical CIDRs lost their independent site/interface identity: %#v", networks)
	}
}
