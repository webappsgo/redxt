package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestACMEDNSRegisterAndUpdateAreScopedToOneTXTRecord(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	cookie := ts.account(t, "acmednsowner")
	owner, _, err := ts.svc.ResolveSession(ctx, cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	org, err := ts.svc.CreateOrg(ctx, owner.ID, service.CreateOrgInput{Slug: "acmednsorg", Name: "ACME DNS"})
	if err != nil {
		t.Fatal(err)
	}
	zone, err := ts.svc.CreateZone(ctx, org.ID, owner.ID, service.ZoneInput{Name: "acme.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.svc.Store().VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatal(err)
	}
	ts.handler.config.Server.Features.DDNS.ParentZones = []string{"acme.example.test"}
	urls := urlvars.New(urlvars.Options{Domain: "example.com", Hostname: "example.com"})
	routes := PublicDataHosts(ts.handler.config, urls, nil, ts.svc.Store())

	register := httptest.NewRequest(http.MethodPost, "https://ddns.example.com/register", strings.NewReader(`{"allowfrom":["198.51.100.27/24"]}`))
	register.Host = "ddns.example.com"
	register.Header.Set("Content-Type", "application/json")
	registerResponse := httptest.NewRecorder()
	handled := routes(registerResponse, register)
	if !handled || registerResponse.Code != http.StatusCreated {
		t.Fatalf("ACME-DNS registration handled=%t status=%d: %s", handled, registerResponse.Code, registerResponse.Body.String())
	}
	var credentials struct {
		AllowFrom  []string `json:"allowfrom"`
		FullDomain string   `json:"fulldomain"`
		Password   string   `json:"password"`
		Subdomain  string   `json:"subdomain"`
		Username   string   `json:"username"`
	}
	if err := json.Unmarshal(registerResponse.Body.Bytes(), &credentials); err != nil {
		t.Fatal(err)
	}
	if len(credentials.Username) != 36 || len(credentials.Password) < 32 || credentials.FullDomain == "" || credentials.Subdomain == "" || len(credentials.AllowFrom) != 1 || credentials.AllowFrom[0] != "198.51.100.0/24" {
		t.Fatalf("ACME-DNS registration response = %+v", credentials)
	}
	account, err := ts.svc.Store().ACMEDNSAccountByUsername(ctx, credentials.Username)
	if err != nil || security.VerifyTokenHash(credentials.Password, account.PasswordHash) == false {
		t.Fatalf("stored ACME-DNS credential: account=%+v err=%v", account, err)
	}
	if strings.Contains(account.PasswordHash, credentials.Password) {
		t.Fatal("ACME-DNS account stored a plaintext password")
	}

	challenge := strings.Repeat("A", 43)
	body, err := json.Marshal(map[string]string{"subdomain": credentials.Subdomain, "txt": challenge})
	if err != nil {
		t.Fatal(err)
	}
	update := httptest.NewRequest(http.MethodPost, "https://ddns.example.com/update", strings.NewReader(string(body)))
	update.Host = "ddns.example.com"
	update.RemoteAddr = "198.51.100.27:42000"
	update.Header.Set("Content-Type", "application/json")
	update.Header.Set("X-Api-User", credentials.Username)
	update.Header.Set("X-Api-Key", credentials.Password)
	updateResponse := httptest.NewRecorder()
	if !routes(updateResponse, update) || updateResponse.Code != http.StatusOK || !strings.Contains(updateResponse.Body.String(), challenge) {
		t.Fatalf("ACME-DNS update response = %d: %s", updateResponse.Code, updateResponse.Body.String())
	}

	denied := httptest.NewRequest(http.MethodPost, "https://ddns.example.com/update", strings.NewReader(string(body)))
	denied.Host = "ddns.example.com"
	denied.RemoteAddr = "203.0.113.27:42000"
	denied.Header = update.Header.Clone()
	deniedResponse := httptest.NewRecorder()
	if !routes(deniedResponse, denied) || deniedResponse.Code != http.StatusForbidden {
		t.Fatalf("ACME-DNS denied source response = %d: %s", deniedResponse.Code, deniedResponse.Body.String())
	}

	updatedZone, records, err := ts.svc.Store().RDAPZoneByName(ctx, zone.Name)
	if err != nil || updatedZone.ID != zone.ID {
		t.Fatalf("read updated ACME DNS zone: zone=%+v err=%v", updatedZone, err)
	}
	found := false
	for _, record := range records {
		if record.Name == account.Hostname && record.Type == "TXT" && record.RData == `"`+challenge+`"` {
			found = true
		}
	}
	if !found {
		t.Fatalf("ACME-DNS TXT record %q with challenge was not stored: %+v", account.Hostname, records)
	}
}

func TestACMEDNSRegistrationRejectsInvalidAllowFrom(t *testing.T) {
	ts := newTestServer(t)
	urls := urlvars.New(urlvars.Options{Domain: "example.com", Hostname: "example.com"})
	routes := PublicDataHosts(ts.handler.config, urls, nil, ts.svc.Store())
	request := httptest.NewRequest(http.MethodPost, "https://ddns.example.com/register", strings.NewReader(`{"allowfrom":["not-a-prefix"]}`))
	request.Host = "ddns.example.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handled := routes(response, request)
	if !handled || response.Code != http.StatusBadRequest {
		t.Fatalf("invalid allowfrom handled=%t status=%d: %s", handled, response.Code, response.Body.String())
	}
}
