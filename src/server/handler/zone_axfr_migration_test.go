package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
	rextdns "github.com/webappsgo/redxt/src/dns"
)

type bindAXFRPreviewSource struct{}

func (bindAXFRPreviewSource) AuthoritativeZone(context.Context, string) (rextdns.Zone, bool, error) {
	return rextdns.Zone{
		ID: 1, Name: "example.test.", Kind: "primary", Serial: 2026121501,
		MName: "ns1.example.test.", RName: "hostmaster.example.test.", Refresh: 3600,
		Retry: 900, Expire: 1209600, MinimumTTL: 300, SOATTL: 600, DefaultTTL: 3600,
	}, true, nil
}

func (bindAXFRPreviewSource) ZoneRecords(context.Context, int64) ([]rextdns.Record, error) {
	return []rextdns.Record{{
		Name: "www", Type: "A", Class: "IN", TTL: 120,
		RData: "192.0.2.40", Healthy: true,
	}}, nil
}

func TestBINDAXFRMigrationBlocksPrivateTargetsByDefault(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "bindaxfrmigration")
	secret := "must-not-appear-in-errors"
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/bindaxfrmigration/zone-migrations/axfr-preview", strings.NewReader(
		`{"name":"example.test","endpoint":"127.0.0.1:53","tsig_key_name":"key.example.test","tsig_algorithm":"hmac-sha256","tsig_secret":"`+secret+`"}`,
	))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("private migration target: status = %d (%s), want 422", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), secret) {
		t.Fatal("migration error exposed the request TSIG secret")
	}
}

func TestBINDAXFRMigrationReturnsValidatedMasterFileWithPrivateOptIn(t *testing.T) {
	privateIP := availablePrivateIPv4(t)
	listener, err := net.Listen("tcp", net.JoinHostPort(privateIP.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	const keyName = "migration.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("migration test secret"))
	server := rextdns.NewAuthoritativeWithSource(bindAXFRPreviewSource{})
	server.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == "example.test.", nil
	})
	provider := rextdns.NewDynamicTSIGProvider(func(string) (rextdns.TSIGCredential, error) {
		return rextdns.TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	dnsServer, err := rextdns.StartDo53(privateIP.String(), port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dnsServer.Shutdown() })

	ts := newTestServer(t)
	ts.handler.config.DNS.Migration.AllowPrivateTargets = true
	cookie := ts.account(t, "bindaxfrsuccess")
	body := `{"name":"example.test","endpoint":"` + net.JoinHostPort(privateIP.String(), portText) + `","tsig_key_name":"` + keyName + `","tsig_algorithm":"hmac-sha256","tsig_secret":"` + secret + `"}`
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/bindaxfrsuccess/zone-migrations/axfr-preview", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("AXFR preview: status = %d (%s)", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Name          string         `json:"name"`
			Serial        uint32         `json:"serial"`
			RecordCount   int            `json:"record_count"`
			RecordsByType map[string]int `json:"records_by_type"`
			MasterFile    string         `json:"master_file"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode AXFR preview: %v (%s)", err, response.Body.String())
	}
	if result.Data.Name != "example.test." || result.Data.Serial != 2026121501 || result.Data.RecordCount != 1 ||
		result.Data.RecordsByType["A"] != 1 || !strings.Contains(result.Data.MasterFile, "www.example.test.") {
		t.Fatalf("AXFR preview report = %+v", result.Data)
	}
	if strings.Contains(response.Body.String(), secret) {
		t.Fatal("AXFR preview returned its request TSIG secret")
	}
}

func availablePrivateIPv4(t *testing.T) net.IP {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.To4() != nil && ip.IsPrivate() {
				return ip.To4()
			}
		}
	}
	t.Skip("a private IPv4 interface address is required for the AXFR opt-in test")
	return nil
}
