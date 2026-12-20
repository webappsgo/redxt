package handler

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestLocalizedDomainListItemUsesTranslatedLifecycleLabels(t *testing.T) {
	got := localizedDomainListItem("de", domainView{
		Domain: "example.test", Status: "pending", SSLStatus: "expired",
	})
	if got.Domain != "example.test" || got.Status != "Ausstehend" || got.SSLStatus != "Abgelaufen" {
		t.Fatalf("localized domain list item = %#v", got)
	}

	unknown := localizedDomainListItem("de", domainView{Status: "future", SSLStatus: "future"})
	if unknown.Status != "Unbekannt" || unknown.SSLStatus != "Unbekannt" {
		t.Fatalf("unknown domain statuses = %#v", unknown)
	}
}

func TestLocalizedDomainViewTranslatesVerificationSSLChallengeAndPurpose(t *testing.T) {
	got := localizedDomainView("de", domainView{
		Status: "active", VerificationStatus: "verified", SSLStatus: "active",
		SSLChallenge: "dns-01", Purpose: "gateway",
	})
	if got.StatusDisplay != "Aktiv" || got.VerificationStatusDisplay != "Verifiziert" ||
		got.SSLStatusDisplay != "Aktiv" || got.SSLChallengeDisplay != "DNS-01" || got.PurposeDisplay != "Datengateway" {
		t.Fatalf("localized domain view = %#v", got)
	}
}

func TestDomainDNSInstructionsUseRequestLanguage(t *testing.T) {
	resolver := urlvars.New(urlvars.Options{Domain: "dns.example.test", ProjectName: "redxt"})
	resolver.SetPublicIPs("203.0.113.10", "")
	handler := &Handler{publicURLs: resolver}
	withIPs := handler.domainDNS(service.VerificationRecord{Name: "_verify.example.test", Type: "TXT", Value: "token"}, "de")
	if !strings.Contains(withIPs.Routing.Instructions, "Erstelle einen CNAME-Eintrag") || !strings.Contains(withIPs.Routing.Instructions, withIPs.Routing.Target) {
		t.Fatalf("German routing instructions = %q", withIPs.Routing.Instructions)
	}
	if len(withIPs.Routing.TargetIPs) != 1 || withIPs.Routing.TargetIPs[0] != "203.0.113.10" {
		t.Fatalf("routing IPs = %v", withIPs.Routing.TargetIPs)
	}

	resolver.SetPublicIPs("", "")
	withoutIPs := handler.domainDNS(service.VerificationRecord{Name: "_verify.example.test", Type: "TXT", Value: "token"}, "de")
	if !strings.Contains(withoutIPs.Routing.Instructions, "Öffentliche IP-Adressen wurden noch nicht ermittelt") {
		t.Fatalf("German no-IP routing instructions = %q", withoutIPs.Routing.Instructions)
	}
}
