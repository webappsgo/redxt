package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	rextdns "github.com/webappsgo/redxt/src/dns"
)

func TestBINDMigrationPreviewAPI(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "bindmigration")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/bindmigration/zone-migrations/preview", strings.NewReader(`{"configuration":"zone \"example.test\" { type slave; masters { 192.0.2.53; }; };"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("migration preview: status = %d (%s)", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Zones []struct {
				Kind      string   `json:"kind"`
				Primaries []string `json:"primaries"`
			} `json:"zones"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode migration preview: %v (%s)", err, response.Body.String())
	}
	if len(result.Data.Zones) != 1 || result.Data.Zones[0].Kind != "secondary" ||
		len(result.Data.Zones[0].Primaries) != 1 || result.Data.Zones[0].Primaries[0] != "192.0.2.53" {
		t.Fatalf("migration preview zones = %+v", result.Data.Zones)
	}
	if strings.Contains(response.Body.String(), "secret-value") {
		t.Fatal("migration preview exposed key material")
	}
}

func TestBINDMigrationPreviewRejectsMalformedConfiguration(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "badbindmigration")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/badbindmigration/zone-migrations/preview", strings.NewReader(`{"configuration":"zone \"example.test\" { type master;"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed migration preview: status = %d (%s), want 422", response.Code, response.Body.String())
	}
}

func TestBINDZoneImportExportPreservesSOAComment(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "soacomment")
	masterFile := "$ORIGIN soa-comments.example.test.\n$TTL 300\n@ IN SOA ns.soa-comments.example.test. hostmaster.soa-comments.example.test. 2026121501 3600 600 1209600 300 ; zone authority comment\n@ IN NS ns.soa-comments.example.test. ; nameserver comment\nwww IN A 192.0.2.80 ; web host comment\n"
	body, err := json.Marshal(zoneImportInput{Name: "soa-comments.example.test", MasterFile: masterFile})
	if err != nil {
		t.Fatalf("marshal BIND import: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/soacomment/zones/import", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import zone: status = %d (%s)", response.Code, response.Body.String())
	}
	var imported struct {
		Data struct {
			Zone struct {
				ID int64 `json:"id"`
			} `json:"zone"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode imported zone: %v", err)
	}
	zonePath := "/orgs/soacomment/zones/" + strconv.FormatInt(imported.Data.Zone.ID, 10)
	if _, err := ts.db.Exec(`UPDATE zones SET soa_comment = '' WHERE id = ?`, imported.Data.Zone.ID); err != nil {
		t.Fatalf("clear SOA comment before restoring the imported snapshot: %v", err)
	}
	history := httptest.NewRequest(http.MethodGet, ts.base+zonePath+"/history", nil)
	history.AddCookie(cookie)
	historyResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(historyResponse, history)
	if historyResponse.Code != http.StatusOK {
		t.Fatalf("list zone history: status = %d (%s)", historyResponse.Code, historyResponse.Body.String())
	}
	var versions struct {
		Data []struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(historyResponse.Body.Bytes(), &versions); err != nil || len(versions.Data) != 1 {
		t.Fatalf("decode imported zone history: versions=%+v error=%v", versions.Data, err)
	}
	restore := httptest.NewRequest(http.MethodPost, ts.base+zonePath+"/history/"+strconv.FormatInt(versions.Data[0].ID, 10)+"/restore", nil)
	restore.AddCookie(cookie)
	restored := httptest.NewRecorder()
	ts.mux.ServeHTTP(restored, restore)
	var restoredResult struct {
		Data struct {
			SOAComment string `json:"soa_comment"`
		} `json:"data"`
	}
	if restored.Code != http.StatusOK || json.Unmarshal(restored.Body.Bytes(), &restoredResult) != nil ||
		restoredResult.Data.SOAComment != "zone authority comment" {
		t.Fatalf("restore zone history: status = %d (%s)", restored.Code, restored.Body.String())
	}
	export := httptest.NewRequest(http.MethodGet, ts.base+zonePath+"/export?format=bind", nil)
	export.AddCookie(cookie)
	exported := httptest.NewRecorder()
	ts.mux.ServeHTTP(exported, export)
	if exported.Code != http.StatusOK {
		t.Fatalf("export zone: status = %d (%s)", exported.Code, exported.Body.String())
	}
	for _, comment := range []string{"; zone authority comment", "; nameserver comment", "; web host comment"} {
		if !strings.Contains(exported.Body.String(), comment) {
			t.Errorf("BIND export omitted %q: %s", comment, exported.Body.String())
		}
	}
}

func TestBINDLiveMigrationPreviewTransfersEveryZoneAndPreservesSecondaryRole(t *testing.T) {
	configuration := `key "migration-key" { algorithm hmac-sha256; secret "do-not-return"; };
zone "primary.example.test" { type master; };
zone "secondary.example.test" { type slave; masters { 192.0.2.53 port 5353; }; };
`
	input := bindLiveMigrationInput{
		Configuration: configuration, Endpoint: "bind.example.test:5300",
		TSIGKeyName: "migration-key", TSIGAlgorithm: "hmac-sha256", TSIGSecret: "request-only-secret",
	}
	type transferCall struct{ endpoint, name string }
	var calls []transferCall
	fetch := func(_ context.Context, endpoint, name, keyName, algorithm, secret string, options rextdns.BINDAXFROptions) ([]mdns.RR, error) {
		calls = append(calls, transferCall{endpoint: endpoint, name: name})
		if keyName != input.TSIGKeyName || algorithm != input.TSIGAlgorithm || secret != input.TSIGSecret || options.AllowPrivateTargets {
			t.Fatalf("fetch received incorrect credentials or network policy")
		}
		soa, err := mdns.NewRR(name + " 300 IN SOA ns.example.test. hostmaster.example.test. 7 3600 600 86400 300")
		if err != nil {
			t.Fatalf("parse SOA fixture: %v", err)
		}
		address, err := mdns.NewRR(name + " 300 IN A 192.0.2.10")
		if err != nil {
			t.Fatalf("parse address fixture: %v", err)
		}
		closingSOA, err := mdns.NewRR(soa.String())
		if err != nil {
			t.Fatalf("parse closing SOA fixture: %v", err)
		}
		return []mdns.RR{soa, address, closingSOA}, nil
	}

	report, err := buildBINDLiveMigrationReport(context.Background(), input, false, fetch)
	if err != nil {
		t.Fatalf("buildBINDLiveMigrationReport: %v", err)
	}
	if len(calls) != 2 || calls[0] != (transferCall{endpoint: "bind.example.test:5300", name: "primary.example.test"}) ||
		calls[1] != (transferCall{endpoint: "192.0.2.53:5353", name: "secondary.example.test"}) {
		t.Fatalf("AXFR calls = %#v", calls)
	}
	if len(report.Zones) != 2 || report.Zones[0].Kind != "primary" || report.Zones[0].Transfer == nil ||
		report.Zones[1].Kind != "secondary" || report.Zones[1].Transfer == nil ||
		len(report.Zones[1].Primaries) != 1 || report.Zones[1].Primaries[0] != "192.0.2.53:5353" {
		t.Fatalf("migration zone report = %+v", report.Zones)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal live migration report: %v", err)
	}
	if strings.Contains(string(encoded), "do-not-return") || strings.Contains(string(encoded), "request-only-secret") {
		t.Fatal("live migration report exposed BIND or request TSIG secret material")
	}
}

func TestBINDLiveMigrationPreviewKeepsZoneFailuresScoped(t *testing.T) {
	input := bindLiveMigrationInput{
		Configuration: `zone "first.example.test" { type master; }; zone "second.example.test" { type master; };`,
		Endpoint:      "bind.example.test:53",
	}
	fetch := func(_ context.Context, _, name, _, _, _ string, _ rextdns.BINDAXFROptions) ([]mdns.RR, error) {
		if name == "first.example.test" {
			return nil, context.DeadlineExceeded
		}
		soa, err := mdns.NewRR(name + " 300 IN SOA ns.example.test. hostmaster.example.test. 8 3600 600 86400 300")
		if err != nil {
			t.Fatalf("parse SOA fixture: %v", err)
		}
		closingSOA, err := mdns.NewRR(soa.String())
		if err != nil {
			t.Fatalf("parse closing SOA fixture: %v", err)
		}
		return []mdns.RR{soa, closingSOA}, nil
	}

	report, err := buildBINDLiveMigrationReport(context.Background(), input, false, fetch)
	if err != nil {
		t.Fatalf("buildBINDLiveMigrationReport: %v", err)
	}
	if len(report.Zones) != 2 || report.Zones[0].Transfer != nil || report.Zones[0].TransferError == "" ||
		report.Zones[1].Transfer == nil || report.Zones[1].TransferError != "" {
		t.Fatalf("zone-local transfer results = %+v", report.Zones)
	}
}

func TestBINDLiveMigrationUsesConfiguredPerMasterTSIGKey(t *testing.T) {
	input := bindLiveMigrationInput{
		Configuration: `key "secondary-key" { algorithm hmac-sha256; secret "c2VjcmV0"; };
zone "secondary.example.test" { type slave; masters { 192.0.2.53 key "secondary-key"; }; };`,
	}
	fetch := func(_ context.Context, endpoint, name, keyName, algorithm, secret string, _ rextdns.BINDAXFROptions) ([]mdns.RR, error) {
		if endpoint != "192.0.2.53" || keyName != "secondary-key." || algorithm != "hmac-sha256" || secret != "c2VjcmV0" {
			t.Fatalf("per-master AXFR credential or endpoint mismatch")
		}
		soa, err := mdns.NewRR(name + " 300 IN SOA ns.example.test. hostmaster.example.test. 8 3600 600 86400 300")
		if err != nil {
			t.Fatalf("parse SOA fixture: %v", err)
		}
		address, err := mdns.NewRR(name + " 300 IN A 192.0.2.10")
		if err != nil {
			t.Fatalf("parse address fixture: %v", err)
		}
		closingSOA, err := mdns.NewRR(soa.String())
		if err != nil {
			t.Fatalf("parse closing SOA fixture: %v", err)
		}
		return []mdns.RR{soa, address, closingSOA}, nil
	}
	report, err := buildBINDLiveMigrationReport(context.Background(), input, false, fetch)
	if err != nil {
		t.Fatalf("buildBINDLiveMigrationReport: %v", err)
	}
	if len(report.Zones) != 1 || report.Zones[0].Transfer == nil ||
		len(report.Zones[0].Primaries) != 1 || len(report.Configuration.Zones[0].PrimaryKeyNames) != 1 {
		t.Fatalf("per-master migration report = %+v", report.Zones)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal migration report: %v", err)
	}
	if strings.Contains(string(encoded), "c2VjcmV0") {
		t.Fatal("per-master TSIG secret appeared in the migration report")
	}
}

func TestBINDLiveMigrationTriesSecondaryMastersInOrder(t *testing.T) {
	input := bindLiveMigrationInput{
		Configuration: `key "first-key" { algorithm hmac-sha256; secret "YQ=="; };
key "second-key" { algorithm hmac-sha256; secret "Yg=="; };
zone "secondary.example.test" { type slave; masters { 192.0.2.53 key "first-key"; 192.0.2.54 key "second-key"; }; };`,
	}
	type transferAttempt struct{ endpoint, keyName, secret string }
	var attempts []transferAttempt
	fetch := func(_ context.Context, endpoint, name, keyName, algorithm, secret string, _ rextdns.BINDAXFROptions) ([]mdns.RR, error) {
		attempts = append(attempts, transferAttempt{endpoint: endpoint, keyName: keyName, secret: secret})
		if algorithm != "hmac-sha256" {
			t.Fatalf("secondary master algorithm = %q", algorithm)
		}
		if endpoint == "192.0.2.53" {
			return nil, context.DeadlineExceeded
		}
		if endpoint != "192.0.2.54" {
			t.Fatalf("secondary master failover endpoint = %q", endpoint)
		}
		soa, err := mdns.NewRR(name + " 300 IN SOA ns.example.test. hostmaster.example.test. 9 3600 600 86400 300")
		if err != nil {
			t.Fatalf("parse SOA fixture: %v", err)
		}
		address, err := mdns.NewRR(name + " 300 IN A 192.0.2.10")
		if err != nil {
			t.Fatalf("parse address fixture: %v", err)
		}
		closingSOA, err := mdns.NewRR(soa.String())
		if err != nil {
			t.Fatalf("parse closing SOA fixture: %v", err)
		}
		return []mdns.RR{soa, address, closingSOA}, nil
	}
	report, err := buildBINDLiveMigrationReport(context.Background(), input, false, fetch)
	if err != nil {
		t.Fatalf("buildBINDLiveMigrationReport: %v", err)
	}
	if len(attempts) != 2 || attempts[0] != (transferAttempt{endpoint: "192.0.2.53", keyName: "first-key.", secret: "YQ=="}) ||
		attempts[1] != (transferAttempt{endpoint: "192.0.2.54", keyName: "second-key.", secret: "Yg=="}) {
		t.Fatalf("secondary master attempts = %#v", attempts)
	}
	if len(report.Zones) != 1 || report.Zones[0].Transfer == nil || len(report.Zones[0].Primaries) != 2 {
		t.Fatalf("secondary master failover report = %+v", report.Zones)
	}
}

func TestBINDLiveMigrationPreviewAPIRouteReturnsZoneScopedFailure(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "bindlivepreview")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/bindlivepreview/zone-migrations/live-preview", strings.NewReader(
		`{"configuration":"zone \"example.test\" { type master; };","endpoint":"not-an-endpoint","tsig_key_name":"migration-key","tsig_algorithm":"hmac-sha256","tsig_secret":"request-only-secret"}`,
	))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("live migration preview: status = %d (%s)", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Zones []struct {
				Name          string `json:"name"`
				TransferError string `json:"transfer_error"`
			} `json:"zones"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode live migration preview: %v (%s)", err, response.Body.String())
	}
	if len(result.Data.Zones) != 1 || result.Data.Zones[0].Name != "example.test" || result.Data.Zones[0].TransferError == "" {
		t.Fatalf("live migration result = %+v", result.Data.Zones)
	}
	if strings.Contains(response.Body.String(), "request-only-secret") {
		t.Fatal("live migration API returned the request TSIG secret")
	}
}

func TestBINDLiveMigrationApplyAPIRouteReportsUntransferredZoneWithoutCreatingIt(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "bindliveapply")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/bindliveapply/zone-migrations/apply", strings.NewReader(
		`{"configuration":"zone \"example.test\" { type master; };","endpoint":"not-an-endpoint","tsig_secret":"request-only-secret"}`,
	))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("live migration apply: status = %d (%s)", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Zones []struct {
				Name   string `json:"name"`
				Status string `json:"status"`
				Detail string `json:"detail"`
			} `json:"zones"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode live migration apply: %v (%s)", err, response.Body.String())
	}
	if len(result.Data.Zones) != 1 || result.Data.Zones[0].Name != "example.test" ||
		result.Data.Zones[0].Status != "skipped" || result.Data.Zones[0].Detail == "" {
		t.Fatalf("live migration apply result = %+v", result.Data.Zones)
	}
	if strings.Contains(response.Body.String(), "request-only-secret") {
		t.Fatal("live migration apply response exposed the request TSIG secret")
	}
	list := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/bindliveapply/zones", nil)
	list.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusOK || strings.Contains(listResponse.Body.String(), "example.test") {
		t.Fatalf("zone list after failed transfer = %d (%s), expected no imported zone", listResponse.Code, listResponse.Body.String())
	}
}

func TestApplyBINDLiveMigrationImportsSafePrimaryAndSecondaryAndScopedKey(t *testing.T) {
	ts := newTestServer(t)
	ts.account(t, "bindapplysuccess")
	ctx := context.Background()
	var actorID int64
	if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "bindapplysuccess").Scan(&actorID); err != nil {
		t.Fatalf("read account id: %v", err)
	}
	access, err := ts.svc.AccessBySlug(ctx, "bindapplysuccess", actorID)
	if err != nil {
		t.Fatalf("resolve organization access: %v", err)
	}
	masterFile := `$ORIGIN migration.example.test.
$TTL 300
@ IN SOA ns.migration.example.test. hostmaster.migration.example.test. 2026121501 3600 600 1209600 300
@ IN NS ns.migration.example.test.
www IN A 192.0.2.10
`
	input := bindLiveMigrationInput{Configuration: `key "transfer-key" { algorithm hmac-sha256; secret "c2VjcmV0"; };
key "update-key" { algorithm hmac-sha256; secret "dXBkYXRl"; };`}
	preview := bindLiveMigrationReport{
		Configuration: rextdns.BINDConfigReport{Zones: []rextdns.BINDConfigZone{
			{Name: "migration.example.test.", Kind: "primary", TransferRules: []string{"internal"}, TransferNetworks: []string{"192.0.2.0/24", "198.51.100.4"}, AlsoNotify: []string{"192.0.2.54"}, AlsoNotifyKeyNames: []string{"transfer-key."}},
			{Name: "secondary.example.test.", Kind: "secondary", Primaries: []string{"192.0.2.53"}, PrimaryKeyNames: []string{"transfer-key."}},
			{Name: "mixed.example.test.", Kind: "secondary", Primaries: []string{"192.0.2.53", "192.0.2.54"}, PrimaryKeyNames: []string{"transfer-key.", ""}},
			{Name: "permissive.example.test.", Kind: "primary", PermissiveTransfer: true},
			{Name: "policy.example.test.", Kind: "primary", HasUpdatePolicy: true, UpdatePolicyKeyNames: []string{"update-key"}, UpdatePolicyGrants: []rextdns.BINDConfigUpdateGrant{{KeyName: "update-key", Name: "dhcp.policy.example.test.", Types: []string{"A", "AAAA"}}}},
		}},
		Zones: []bindLiveMigrationZone{
			{Name: "migration.example.test.", Kind: "primary", Transfer: &bindAXFRMigrationReport{MasterFile: masterFile}},
			{Name: "secondary.example.test.", Kind: "secondary", Primaries: []string{"192.0.2.53"}, PrimaryKeyNames: []string{"transfer-key."}, Transfer: &bindAXFRMigrationReport{MasterFile: masterFile}},
			{Name: "mixed.example.test.", Kind: "secondary", Primaries: []string{"192.0.2.53", "192.0.2.54"}, PrimaryKeyNames: []string{"transfer-key.", ""}, Transfer: &bindAXFRMigrationReport{MasterFile: masterFile}},
			{Name: "permissive.example.test.", Kind: "primary", Transfer: &bindAXFRMigrationReport{MasterFile: masterFile}},
			{Name: "policy.example.test.", Kind: "primary", Transfer: &bindAXFRMigrationReport{MasterFile: strings.ReplaceAll(masterFile, "migration.example.test.", "policy.example.test.")}},
		},
	}
	result, err := ts.handler.applyBINDLiveMigration(ctx, access.Org.ID, actorID, access, input, preview)
	if err != nil {
		t.Fatalf("apply BIND migration: %v", err)
	}
	if len(result.Zones) != 5 || result.Zones[0].Status != "imported" || result.Zones[0].RecordCount == 0 ||
		result.Zones[1].Status != "imported" || result.Zones[1].RecordCount != 0 || result.Zones[0].VerificationTXT == "" ||
		result.Zones[2].Status != "skipped" || result.Zones[2].Detail == "" ||
		result.Zones[3].Status != "skipped" || result.Zones[3].Detail == "" || result.Zones[4].Status != "imported" {
		t.Fatalf("BIND migration apply results = %+v", result.Zones)
	}
	if len(result.Keys) != 2 || result.Keys[0].Status != "imported" || result.Keys[1].Status != "imported" {
		t.Fatalf("BIND migration key results = %+v", result.Keys)
	}
	importedKeys, err := ts.svc.TSIGKeys(ctx, access.Org.ID, actorID)
	if err != nil || len(importedKeys) != 2 {
		t.Fatalf("imported TSIG grants = %+v, error = %v; want notify and transfer access", importedKeys, err)
	}
	var scopedPolicy []struct {
		Zone    string   `json:"zone"`
		Actions []string `json:"actions"`
		Names   []string `json:"names"`
		Types   []string `json:"types"`
	}
	var foundTransfer, foundPolicy bool
	for _, key := range importedKeys {
		if key.Name == "transfer-key." {
			foundTransfer = strings.Contains(string(key.Grants), `"notify"`) && strings.Contains(string(key.Grants), `"transfer"`)
		}
		if key.Name == "update-key" {
			if err := json.Unmarshal(key.Grants, &scopedPolicy); err != nil {
				t.Fatalf("decode scoped update policy: %v", err)
			}
			foundPolicy = len(scopedPolicy) == 1 && scopedPolicy[0].Zone == "policy.example.test." &&
				len(scopedPolicy[0].Actions) == 1 && scopedPolicy[0].Actions[0] == "update" &&
				len(scopedPolicy[0].Names) == 1 && scopedPolicy[0].Names[0] == "dhcp.policy.example.test." &&
				len(scopedPolicy[0].Types) == 2 && scopedPolicy[0].Types[0] == "A" && scopedPolicy[0].Types[1] == "AAAA"
		}
	}
	if !foundTransfer || !foundPolicy {
		t.Fatalf("imported transfer/update grants did not preserve their scopes: %+v", importedKeys)
	}
	zones, err := ts.svc.ListZones(ctx, access.Org.ID, actorID)
	if err != nil {
		t.Fatalf("list imported zones: %v", err)
	}
	for _, zone := range zones {
		if zone.Name == "migration.example.test." {
			if strings.Join(zone.AllowTransfer, ",") != "192.0.2.0/24,198.51.100.4/32" {
				t.Fatalf("primary transfer ACL networks = %v", zone.AllowTransfer)
			}
		}
		if zone.Name == "mixed.example.test." {
			t.Fatal("secondary zone with mixed TSIG and keyless masters was imported")
		}
		if zone.Name == "secondary.example.test." {
			records, listErr := ts.svc.ListZoneRecords(ctx, access.Org.ID, actorID, zone.ID)
			if listErr != nil {
				t.Fatalf("list secondary zone records: %v", listErr)
			}
			if len(records) != 0 {
				t.Fatalf("secondary import copied %d AXFR records", len(records))
			}
			return
		}
	}
	t.Fatal("secondary zone was not imported")
}

func TestBINDLiveMigrationWebPageRendersFormAndRedactsSubmittedSecrets(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "bindliveweb")
	page := ts.do(t, http.MethodGet, "/orgs/bindliveweb/zone-migrations/live-preview", nil, cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `enctype="multipart/form-data"`) ||
		!strings.Contains(page.Body.String(), `name="csrf_token"`) || !strings.Contains(page.Body.String(), `name="configuration"`) {
		t.Fatalf("BIND migration page status/form = %d: %s", page.Code, page.Body.String())
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	fields := map[string]string{
		"csrf_token": "form-csrf-token",
		"configuration": `key "migration-key" { algorithm hmac-sha256; secret "inline-secret-never-render"; };
zone "example.test" { type master; };`,
		"endpoint":       "not-an-endpoint",
		"tsig_key_name":  "migration-key",
		"tsig_algorithm": "hmac-sha256",
		"tsig_secret":    "submitted-secret-never-render",
	}
	for name, value := range fields {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatalf("write migration form field: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close migration form: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/orgs/bindliveweb/zone-migrations/live-preview", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("BIND migration form status = %d: %s", response.Code, response.Body.String())
	}
	for _, secret := range []string{"inline-secret-never-render", "submitted-secret-never-render"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatalf("BIND migration response echoed submitted credential material")
		}
	}
	if strings.Contains(response.Body.String(), `name="configuration"`) && strings.Contains(response.Body.String(), `inline-secret-never-render`) {
		t.Fatal("BIND migration response repopulated the configuration form")
	}

	var applyBody bytes.Buffer
	applyWriter := multipart.NewWriter(&applyBody)
	for name, value := range map[string]string{
		"csrf_token":    "form-csrf-token",
		"configuration": `zone "example.test" { type master; };`,
		"endpoint":      "not-an-endpoint",
	} {
		if err := applyWriter.WriteField(name, value); err != nil {
			t.Fatalf("write apply migration field: %v", err)
		}
	}
	if err := applyWriter.Close(); err != nil {
		t.Fatalf("close apply migration form: %v", err)
	}
	applyRequest := httptest.NewRequest(http.MethodPost, "/orgs/bindliveweb/zone-migrations/apply", &applyBody)
	applyRequest.Header.Set("Content-Type", applyWriter.FormDataContentType())
	applyRequest.AddCookie(cookie)
	applyResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(applyResponse, applyRequest)
	if applyResponse.Code != http.StatusOK || !strings.Contains(applyResponse.Body.String(), "Migration apply results") ||
		!strings.Contains(applyResponse.Body.String(), "skipped") {
		t.Fatalf("BIND migration apply form status/body = %d: %s", applyResponse.Code, applyResponse.Body.String())
	}
}
