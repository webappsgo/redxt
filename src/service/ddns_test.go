package service

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/user"
)

func TestDDNSHostReadsAreOrganizationScopedAndRequireMembership(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnsowner")
	viewer := newUser(t, svc, "ddnsviewer")
	outsider := newUser(t, svc, "ddnsoutsider")
	org := newOrg(t, svc, owner.ID, "ddnsorg")
	addMember(t, svc, org, owner.ID, viewer, user.RoleViewer)
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "ddns.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	result, err := svc.store.DB().ExecContext(ctx,
		`INSERT INTO ddns_hostnames (org_id, user_id, zone_id, hostname, last_ipv4, ttl)
		 VALUES (?, ?, ?, ?, ?, ?)`, org.ID, owner.ID, zone.ID, "home.ddns.example.test", "192.0.2.15", 120)
	if err != nil {
		t.Fatalf("insert host: %v", err)
	}
	hostID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("host id: %v", err)
	}
	if _, err = svc.store.DB().ExecContext(ctx,
		`INSERT INTO ddns_updates (hostname_id, protocol, client_ip, result, detail)
		 VALUES (?, 'native', '192.0.2.0/24', 'good', 'address changed')`, hostID); err != nil {
		t.Fatalf("insert update: %v", err)
	}
	hosts, err := svc.DDNSHosts(ctx, org.ID, viewer.ID)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("viewer host list = %d hosts, %v; want one", len(hosts), err)
	}
	if hosts[0].Hostname != "home.ddns.example.test" || hosts[0].LastIPv4 != "192.0.2.15" {
		t.Fatalf("host metadata = %#v", hosts[0])
	}
	details, err := svc.DDNSHost(ctx, org.ID, viewer.ID, hostID)
	if err != nil || len(details.Updates) != 1 || details.Updates[0].ClientIP != "192.0.2.0/24" {
		t.Fatalf("host details = %#v, %v; want anonymized history", details, err)
	}
	if _, err = svc.DDNSHosts(ctx, org.ID, outsider.ID); err != ErrNotFound {
		t.Fatalf("outsider list error = %v, want not found", err)
	}
	if _, err = svc.DDNSHost(ctx, org.ID, outsider.ID, hostID); err != ErrNotFound {
		t.Fatalf("outsider detail error = %v, want not found", err)
	}
	if _, err = svc.DDNSHost(ctx, org.ID+1, owner.ID, hostID); err != ErrNotFound {
		t.Fatalf("cross-org host error = %v, want not found", err)
	}
}

func TestDDNSHostParkingSettingsHonorEditorPermission(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnsparkowner")
	editor := newUser(t, svc, "ddnsparkeditor")
	viewer := newUser(t, svc, "ddnsparkviewer")
	org := newOrg(t, svc, owner.ID, "ddnsparkorg")
	addMember(t, svc, org, owner.ID, editor, user.RoleEditor)
	addMember(t, svc, org, owner.ID, viewer, user.RoleViewer)
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "parking.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	result, err := svc.store.DB().ExecContext(ctx,
		`INSERT INTO ddns_hostnames (org_id, user_id, zone_id, hostname, ttl)
		 VALUES (?, ?, ?, ?, ?)`, org.ID, owner.ID, zone.ID, "home.parking.example.test", 60)
	if err != nil {
		t.Fatalf("insert host: %v", err)
	}
	hostID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("host id: %v", err)
	}
	parked := true
	page := "Unavailable"
	updated, err := svc.UpdateDDNSHost(ctx, org.ID, editor.ID, hostID, DDNSHostPatch{
		Parked: &parked, ParkingPage: &page,
	})
	if err != nil || !updated.Parked || updated.ParkingPage != page {
		t.Fatalf("editor update = %#v, %v", updated, err)
	}
	if _, err = svc.UpdateDDNSHost(ctx, org.ID, viewer.ID, hostID, DDNSHostPatch{Parked: &parked}); err != ErrForbidden {
		t.Fatalf("viewer update error = %v, want forbidden", err)
	}
	if _, err = svc.UpdateDDNSHost(ctx, org.ID, editor.ID, hostID, DDNSHostPatch{}); !errors.Is(err, ErrValidation) {
		t.Fatalf("empty update error = %v, want validation failure", err)
	}
}

func TestCreateDDNSHostUsesConfiguredParentAndAtomicUserQuota(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnscreateowner")
	org := newOrg(t, svc, owner.ID, "ddnscreateorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "ddns.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"ddns.example.test"}
	svc.config.Server.Features.DDNS.MaxHostsPerUser = 1

	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
		Hostname: "Node.DDNS.Example.Test.",
	})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	if created.Host.Hostname != "node.ddns.example.test." || created.Host.TTL != 60 || created.Credential == "" {
		t.Fatalf("created host = %#v", created)
	}
	if !strings.HasPrefix(created.Credential, "usr_") {
		t.Fatalf("credential prefix = %q, want usr_", created.Credential[:4])
	}
	auth, err := svc.AuthenticateToken(ctx, created.Credential)
	if err != nil || auth.Token.Capability != "ddns:update:"+strconv.FormatInt(created.Host.ID, 10) {
		t.Fatalf("host token capability = %q, %v", auth.Token.Capability, err)
	}
	if _, err = svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
		Hostname: "another.ddns.example.test",
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("second host error = %v, want quota exceeded", err)
	}
	if _, err = svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
		Hostname: "admin.ddns.example.test",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("reserved host error = %v, want validation failure", err)
	}
}

func TestDDNSHostOptionalMXLifecyclePreservesAddressRecords(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnsmxowner")
	org := newOrg(t, svc, owner.ID, "ddnsmxorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "mx.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"mx.example.test"}
	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
		Hostname: "node.mx.example.test", MXExchange: "mail.example.test", MXPreference: 10,
		CNAMEAlias: "front.mx.example.test",
	})
	if err != nil {
		t.Fatalf("CreateDDNSHost with MX: %v", err)
	}
	if created.Host.MXExchange != "mail.example.test." || created.Host.MXPreference != 10 {
		t.Fatalf("created MX settings = %#v", created.Host)
	}
	ipv4 := "192.0.2.25"
	if _, err = svc.ApplyDDNSUpdate(ctx, owner.ID, created.Host.ID, DDNSUpdateInput{Hostname: created.Host.Hostname, IPv4: &ipv4}); err != nil {
		t.Fatalf("ApplyDDNSUpdate: %v", err)
	}
	newExchange := "mail2.example.test"
	pref := uint32(0)
	updated, err := svc.UpdateDDNSHost(ctx, org.ID, owner.ID, created.Host.ID, DDNSHostPatch{MXExchange: &newExchange, MXPreference: &pref})
	if err != nil || updated.MXExchange != "mail2.example.test." || updated.MXPreference != 0 {
		t.Fatalf("update MX settings = %#v, %v", updated, err)
	}
	records, err := svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
	if err != nil {
		t.Fatalf("ListZoneRecords: %v", err)
	}
	foundA, foundMX, foundCNAME := false, false, false
	for _, record := range records {
		if record.Name == created.Host.Hostname {
			foundA = foundA || (record.Type == "A" && record.RData == ipv4)
			foundMX = foundMX || (record.Type == "MX" && record.RData == "0 mail2.example.test.")
		}
		foundCNAME = foundCNAME || (record.Name == created.Host.CNAMEAlias && record.Type == "CNAME" && record.RData == created.Host.Hostname)
	}
	if !foundA || !foundMX || !foundCNAME {
		t.Fatalf("records after MX update = %#v; want A and MX at the host plus its separate CNAME alias", records)
	}
	clearExchange := ""
	updated, err = svc.UpdateDDNSHost(ctx, org.ID, owner.ID, created.Host.ID, DDNSHostPatch{MXExchange: &clearExchange})
	if err != nil || updated.MXExchange != "" || updated.MXPreference != 0 {
		t.Fatalf("clear MX = %#v, %v", updated, err)
	}
	records, err = svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
	foundA, foundCNAME = false, false
	for _, record := range records {
		foundA = foundA || (record.Name == created.Host.Hostname && record.Type == "A" && record.RData == ipv4)
		foundCNAME = foundCNAME || (record.Name == created.Host.CNAMEAlias && record.Type == "CNAME" && record.RData == created.Host.Hostname)
	}
	if err != nil || len(records) != 2 || !foundA || !foundCNAME {
		t.Fatalf("records after clearing MX = %#v, %v; want preserved A and separate CNAME", records, err)
	}
}

func TestDDNSHostMXValidation(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnsmxvalidate")
	org := newOrg(t, svc, owner.ID, "ddnsmxvalidateorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "mxvalidate.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"mxvalidate.example.test"}
	for _, input := range []CreateDDNSHostInput{
		{Hostname: "node.mxvalidate.example.test", MXExchange: "bad name.example.test"},
		{Hostname: "other.mxvalidate.example.test", MXPreference: 65536},
	} {
		if _, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, input); !errors.Is(err, ErrValidation) {
			t.Fatalf("CreateDDNSHost(%#v) error = %v; want validation failure", input, err)
		}
	}
}

func TestDDNSHostCNAMEAliasLifecycleUsesSeparateOwner(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnscnameowner")
	org := newOrg(t, svc, owner.ID, "ddnscnameorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "cname.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"cname.example.test"}
	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
		Hostname: "node.cname.example.test", CNAMEAlias: "front.cname.example.test",
	})
	if err != nil || created.Host.CNAMEAlias != "front.cname.example.test." {
		t.Fatalf("CreateDDNSHost with CNAME alias = %#v, %v", created, err)
	}
	ipv4 := "192.0.2.71"
	if _, err := svc.ApplyDDNSUpdate(ctx, owner.ID, created.Host.ID, DDNSUpdateInput{
		Hostname: created.Host.Hostname, IPv4: &ipv4,
	}); err != nil {
		t.Fatalf("ApplyDDNSUpdate: %v", err)
	}
	assertCNAMERecords := func(wantAlias string) {
		t.Helper()
		records, listErr := svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
		if listErr != nil {
			t.Fatalf("ListZoneRecords: %v", listErr)
		}
		var foundAddress, foundAlias bool
		for _, record := range records {
			if record.Type == "A" && record.Name == created.Host.Hostname && record.RData == ipv4 {
				foundAddress = true
			}
			if record.Type == "CNAME" && record.Name == wantAlias && record.RData == created.Host.Hostname {
				foundAlias = true
			}
			if record.Type == "CNAME" && record.Name == created.Host.Hostname {
				t.Errorf("CNAME conflicts with the dynamic hostname's address owner: %#v", record)
			}
		}
		if wantAlias == "" {
			if !foundAddress || foundAlias || len(records) != 1 {
				t.Fatalf("records after clearing CNAME alias = %#v; want only the dynamic A record", records)
			}
			return
		}
		if !foundAddress || !foundAlias || len(records) != 2 {
			t.Fatalf("records for separate CNAME alias = %#v; want dynamic A and alias CNAME", records)
		}
	}
	assertCNAMERecords("front.cname.example.test.")

	newAlias := "front2.cname.example.test"
	updated, err := svc.UpdateDDNSHost(ctx, org.ID, owner.ID, created.Host.ID, DDNSHostPatch{CNAMEAlias: &newAlias})
	if err != nil || updated.CNAMEAlias != "front2.cname.example.test." {
		t.Fatalf("replace CNAME alias = %#v, %v", updated, err)
	}
	assertCNAMERecords("front2.cname.example.test.")

	clearAlias := ""
	updated, err = svc.UpdateDDNSHost(ctx, org.ID, owner.ID, created.Host.ID, DDNSHostPatch{CNAMEAlias: &clearAlias})
	if err != nil || updated.CNAMEAlias != "" {
		t.Fatalf("clear CNAME alias = %#v, %v", updated, err)
	}
	assertCNAMERecords("")
}

func TestDDNSHostCNAMEAliasValidationAndCollision(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnscnamevalidate")
	org := newOrg(t, svc, owner.ID, "ddnscnamevalidateorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "aliascheck.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"aliascheck.example.test"}
	for _, alias := range []string{"node.aliascheck.example.test", "other.example.test", "bad name.aliascheck.example.test"} {
		if _, err = svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
			Hostname: "node.aliascheck.example.test", CNAMEAlias: alias,
		}); !errors.Is(err, ErrValidation) {
			t.Fatalf("CreateDDNSHost with CNAME alias %q error = %v; want validation failure", alias, err)
		}
	}
	if _, err = svc.store.CreateRecord(ctx, model.Record{
		OrgID: org.ID, ZoneID: zone.ID, Name: "used.aliascheck.example.test.", Type: "A", Class: "IN", TTL: 60, RData: "192.0.2.72",
	}, owner.ID); err != nil {
		t.Fatalf("create occupied alias owner: %v", err)
	}
	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{Hostname: "node.aliascheck.example.test"})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	occupiedAlias := "used.aliascheck.example.test"
	if _, err = svc.UpdateDDNSHost(ctx, org.ID, owner.ID, created.Host.ID, DDNSHostPatch{CNAMEAlias: &occupiedAlias}); !errors.Is(err, ErrConflict) {
		t.Fatalf("setting CNAME alias over an existing owner error = %v; want conflict", err)
	}
}

func TestDDNSUpdateChangesRecordsAndStoresAnonymizedHistory(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnsupdateowner")
	org := newOrg(t, svc, owner.ID, "ddnsupdateorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "updates.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"updates.example.test"}
	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{Hostname: "node.updates.example.test"})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	ipv4 := "192.0.2.44"
	txt := "challenge-value"
	updated, err := svc.ApplyDDNSUpdate(ctx, owner.ID, created.Host.ID, DDNSUpdateInput{
		Hostname: created.Host.Hostname, IPv4: &ipv4, TXT: &txt, ClientIP: "192.0.2.123",
	})
	if err != nil || updated.IPv4 != ipv4 || updated.TXT != txt || !updated.Updated {
		t.Fatalf("DDNS update = %#v, %v", updated, err)
	}
	records, err := svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
	if err != nil || len(records) != 2 {
		t.Fatalf("records after update = %d, %v; want A and TXT", len(records), err)
	}
	cleared, err := svc.ApplyDDNSUpdate(ctx, owner.ID, created.Host.ID, DDNSUpdateInput{
		Hostname: created.Host.Hostname, Clear: true,
	})
	if err != nil || cleared.IPv4 != "" || cleared.IPv6 != "" || cleared.TXT != "" {
		t.Fatalf("DDNS clear = %#v, %v", cleared, err)
	}
	records, err = svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("records after clear = %d, %v; want none", len(records), err)
	}
	details, err := svc.DDNSHost(ctx, org.ID, owner.ID, created.Host.ID)
	anonymized := false
	for _, update := range details.Updates {
		if update.ClientIP == "192.0.2.0/24" {
			anonymized = true
		}
	}
	if err != nil || len(details.Updates) != 2 || !anonymized {
		t.Fatalf("update history = %#v, %v; want two entries and anonymized client prefix", details.Updates, err)
	}
}

func TestDeleteDDNSHostRequiresAdminAndRemovesCredentialAndRecords(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnsdeleteowner")
	admin := newUser(t, svc, "ddnsdeleteofficer")
	editor := newUser(t, svc, "ddnsdeleteeditor")
	org := newOrg(t, svc, owner.ID, "ddnsdeleteorg")
	addMember(t, svc, org, owner.ID, admin, user.RoleAdmin)
	addMember(t, svc, org, owner.ID, editor, user.RoleEditor)
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "delete.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"delete.example.test"}
	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{
		Hostname: "node.delete.example.test", CNAMEAlias: "front.delete.example.test",
	})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	ipv4 := "192.0.2.90"
	if _, err = svc.ApplyDDNSUpdate(ctx, owner.ID, created.Host.ID, DDNSUpdateInput{
		Hostname: created.Host.Hostname, IPv4: &ipv4,
	}); err != nil {
		t.Fatalf("ApplyDDNSUpdate: %v", err)
	}
	if err = svc.DeleteDDNSHost(ctx, org.ID, editor.ID, created.Host.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("editor delete error = %v, want forbidden", err)
	}
	if err = svc.DeleteDDNSHost(ctx, org.ID, admin.ID, created.Host.ID); err != nil {
		t.Fatalf("DeleteDDNSHost: %v", err)
	}
	if _, err = svc.DDNSHost(ctx, org.ID, owner.ID, created.Host.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted host lookup error = %v, want not found", err)
	}
	records, err := svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("records after host deletion = %d, %v; want none", len(records), err)
	}
	var tokens int
	err = svc.store.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM tokens WHERE capability = ?`, "ddns:update:"+strconv.FormatInt(created.Host.ID, 10)).Scan(&tokens)
	if err != nil || tokens != 0 {
		t.Fatalf("host credential rows = %d, %v; want none", tokens, err)
	}
}

func TestDDNSCompatibilityCredentialUpdatesOnlyItsAssignedHostname(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "ddnscompatowner")
	org := newOrg(t, svc, owner.ID, "ddnscompatorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "compat.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("activate parent zone: %v", err)
	}
	svc.config.Server.Features.DDNS.ParentZones = []string{"compat.example.test"}
	created, err := svc.CreateDDNSHost(ctx, org.ID, owner.ID, CreateDDNSHostInput{Hostname: "node.compat.example.test"})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	ipv4 := "192.0.2.51"
	updated, err := svc.ApplyDDNSUpdateWithToken(ctx, created.Credential, "node", DDNSUpdateInput{IPv4: &ipv4})
	if err != nil || updated.IPv4 != ipv4 {
		t.Fatalf("relative-name update = %#v, %v", updated, err)
	}
	if _, err = svc.ApplyDDNSUpdateWithToken(ctx, created.Credential, "other", DDNSUpdateInput{IPv4: &ipv4}); !errors.Is(err, ErrValidation) {
		t.Fatalf("mismatched hostname error = %v, want validation failure", err)
	}
	if _, err = svc.ApplyDDNSUpdateWithToken(ctx, created.Credential+"x", "node", DDNSUpdateInput{IPv4: &ipv4}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("invalid credential error = %v, want invalid credentials", err)
	}
	tokens, err := svc.ListTokens(ctx, owner.ID)
	if err != nil {
		t.Fatalf("ListTokens: %v", err)
	}
	var tokenID int64
	for _, token := range tokens {
		if token.Capability == "ddns:update:"+strconv.FormatInt(created.Host.ID, 10) {
			tokenID = token.ID
			break
		}
	}
	if tokenID == 0 {
		t.Fatal("host-scoped credential was not visible to its owner for lifecycle management")
	}
	rotated, err := svc.RotateToken(ctx, owner.ID, tokenID)
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	if _, err = svc.ApplyDDNSUpdateWithToken(ctx, created.Credential, "node", DDNSUpdateInput{IPv4: &ipv4}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("rotated credential error = %v, want old credential invalid", err)
	}
	if _, err = svc.ApplyDDNSUpdateWithToken(ctx, rotated.Secret, "node", DDNSUpdateInput{IPv4: &ipv4}); err != nil {
		t.Fatalf("rotated host credential update: %v", err)
	}
	if err = svc.RevokeToken(ctx, owner.ID, tokenID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err = svc.ApplyDDNSUpdateWithToken(ctx, rotated.Secret, "node", DDNSUpdateInput{IPv4: &ipv4}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("revoked credential error = %v, want invalid credentials", err)
	}
}
