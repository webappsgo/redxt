package store

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	dnsdata "github.com/webappsgo/redxt/src/dns"
)

func TestListZoneQueryLogsScopesFiltersAndRetention(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "querylog-owner", "querylog-owner@example.invalid")
	org := makeOrg(t, s, "querylog-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "querylog.example.test.")
	otherOrg := makeOrg(t, s, "querylog-other-org", owner.ID)
	otherZoneID := makeZone(t, s, otherOrg.ID, "other.example.test.")
	stamp := now()
	insert := func(orgID, zoneID int64, qname string, created, retention time.Time) {
		t.Helper()
		_, err := database.ExecContext(ctx, s.DB(), database.TimeoutWrite,
			`INSERT INTO query_logs (org_id, zone_id, client_ip, transport, qname, qtype,
			 rcode, answer_count, policy_hit, dnssec_status, cache_hit, latency_us, created_at, retention_until)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			orgID, zoneID, "192.0.2.0/24", "do53", qname, "A", "NOERROR", 2,
			"allow", "secure", 1, 1200, database.FormatTime(created), database.FormatTime(retention))
		if err != nil {
			t.Fatalf("insert query log: %v", err)
		}
	}
	insert(org.ID, zoneID, "www.example.test.", stamp.Add(-time.Minute), stamp.Add(time.Hour))
	insert(org.ID, zoneID, "api.example.test.", stamp.Add(-2*time.Minute), stamp.Add(time.Hour))
	insert(org.ID, zoneID, "www.example.test.", stamp.Add(-3*time.Minute), stamp.Add(-time.Second))
	insert(otherOrg.ID, otherZoneID, "www.example.test.", stamp.Add(-4*time.Minute), stamp.Add(time.Hour))

	since := stamp.Add(-2 * time.Minute)
	items, total, err := s.ListZoneQueryLogs(ctx, org.ID, zoneID, QueryLogFilter{
		QName: "www.example.test.", QType: "A", RCode: "NOERROR", Transport: "do53",
		Since: &since, Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListZoneQueryLogs: %v", err)
	}
	if len(items) != 1 || total != 1 || items[0].QName != "www.example.test." || items[0].ClientIP != "192.0.2.0/24" || !items[0].CacheHit {
		t.Fatalf("filtered query logs = %+v, want one retained, anonymized event", items)
	}
	if items[0].LatencyUS != 1200 || items[0].AnswerCount != 2 || items[0].DNSSECStatus != "secure" {
		t.Fatalf("query summary fields = %+v", items[0])
	}
	if len(items[0].Answer) != 0 {
		t.Fatalf("query answer = %#v, want empty list", items[0].Answer)
	}
}

func TestRecordDNSQueryStoresAnonymizedEventWithRetention(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "query-record-owner", "query-record-owner@example.invalid")
	org := makeOrg(t, s, "query-record-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "record.example.test.")
	event := dnsdata.QueryAuditEvent{
		OrgID: org.ID, ZoneID: zoneID, ClientIP: "2001:db8:1234:5600::/56", Transport: "do53",
		QName: "www.record.example.test.", QType: "A", QClass: "IN", RCode: "NOERROR",
		AnswerCount: 2, Answer: []string{"www.record.example.test. 120 IN A 192.0.2.10", "www.record.example.test. 120 IN A 192.0.2.11"},
		PolicyHit: "example-policy", LatencyUS: 75,
	}
	if err := s.RecordDNSQuery(ctx, event, 24*time.Hour); err != nil {
		t.Fatalf("RecordDNSQuery: %v", err)
	}
	items, _, err := s.ListZoneQueryLogs(ctx, org.ID, zoneID, QueryLogFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListZoneQueryLogs: %v", err)
	}
	if len(items) != 1 || items[0].ClientIP != event.ClientIP || items[0].AnswerCount != 2 || items[0].LatencyUS != 75 || items[0].PolicyHit != event.PolicyHit {
		t.Fatalf("recorded query event = %+v", items)
	}
	if len(items[0].Answer) != len(event.Answer) || items[0].Answer[1] != event.Answer[1] {
		t.Fatalf("recorded answer records = %#v, want %#v", items[0].Answer, event.Answer)
	}
	if err := s.RecordDNSQuery(ctx, dnsdata.QueryAuditEvent{
		OrgID: org.ID, ZoneID: zoneID, ClientIP: "2001:db8:1234:5678::1", QName: event.QName, QType: "A", RCode: "NOERROR",
	}, 24*time.Hour); err == nil {
		t.Fatal("RecordDNSQuery accepted a non-anonymized client address")
	}
}

func TestOrganizationQueryAnalyticsScopesRetentionAndTimeRange(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner := makeUser(t, s, "analytics-owner", "analytics-owner@example.invalid")
	org := makeOrg(t, s, "analytics-org", owner.ID)
	zoneID := makeZone(t, s, org.ID, "analytics.example.test.")
	otherOrg := makeOrg(t, s, "analytics-other", owner.ID)
	otherZoneID := makeZone(t, s, otherOrg.ID, "other-analytics.example.test.")
	stamp := now()
	insert := func(orgID, zoneID int64, latency int64, created, retention time.Time) {
		t.Helper()
		_, err := database.ExecContext(ctx, s.DB(), database.TimeoutWrite,
			`INSERT INTO query_logs (org_id, zone_id, client_ip, transport, qname, qtype,
			 rcode, answer_count, policy_hit, dnssec_status, cache_hit, latency_us, created_at, retention_until)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			orgID, zoneID, "192.0.2.0/24", "do53", "www.example.test.", "A", "NOERROR", 1,
			"allow", "secure", 0, latency, database.FormatTime(created), database.FormatTime(retention))
		if err != nil {
			t.Fatalf("insert query log: %v", err)
		}
	}
	insert(org.ID, zoneID, 1000, stamp.Add(-time.Minute), stamp.Add(time.Hour))
	insert(org.ID, zoneID, 500, stamp.Add(-2*time.Minute), stamp.Add(time.Hour))
	insert(org.ID, zoneID, 9000, stamp.Add(-time.Minute), stamp.Add(-time.Second))
	insert(otherOrg.ID, otherZoneID, 20000, stamp.Add(-time.Minute), stamp.Add(time.Hour))
	since, until := stamp.Add(-90*time.Second), stamp.Add(time.Second)
	result, err := s.OrganizationQueryAnalytics(ctx, org.ID, &since, &until)
	if err != nil {
		t.Fatalf("OrganizationQueryAnalytics: %v", err)
	}
	if result.QueryCount != 1 || result.AverageLatencyUS != 1000 {
		t.Fatalf("organization analytics = %+v, want one retained in-range event at 1000 microseconds", result)
	}
	all, err := s.OrganizationQueryAnalytics(ctx, org.ID, nil, nil)
	if err != nil {
		t.Fatalf("OrganizationQueryAnalytics without bounds: %v", err)
	}
	if all.QueryCount != 2 || all.AverageLatencyUS != 750 {
		t.Fatalf("unbounded organization analytics = %+v, want two retained events averaging 750 microseconds", all)
	}
}
