package banner

import (
	"strings"
	"testing"
)

func TestBuildUsesResponsiveServerLineOrder(t *testing.T) {
	info := ServerBannerInfo{
		AppName:         "redxt",
		Version:         "1.2.3",
		AppMode:         "development [debugging]",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		URLs:            []string{"https://dns.example.test:8443/redxt"},
		OnionURL:        "http://exampleexampleexample.onion",
		I2PURL:          "http://example.b32.i2p",
		SMTPAddress:     "smtp.example.test:587",
		AdminToken:      "adm_once",
		SetupURL:        "https://dns.example.test:8443/server/administration/setup",
		Lang:            "en",
	}
	banner := Build(info)
	if len(banner.Groups) != 4 {
		t.Fatalf("banner groups = %d, want header, mode, overlays, and listener groups", len(banner.Groups))
	}
	want := []string{
		"redxt · 1.2.3",
		"Running in mode: development [debugging]",
		"Tor: http://exampleexampleexample.onion",
		"I2P: http://example.b32.i2p",
		"SMTP: smtp.example.test:587",
		"Listening on https://dns.example.test:8443/redxt",
		"Server started on December 04, 2026 at 18:19:15 EST",
	}
	var got []string
	for _, group := range banner.Groups {
		for _, line := range group {
			got = append(got, line.Plain)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("server banner lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(banner.After) != 2 || banner.After[0] != "Admin token (shown once): "+info.AdminToken || banner.After[1] != "Setup URL: "+info.SetupURL {
		t.Fatalf("banner after-lines = %q, want the admin token followed by the setup URL", banner.After)
	}
	if banner.Micro != "redxt "+info.URLs[0] {
		t.Fatalf("micro layout = %q, want app name and first listener URL", banner.Micro)
	}
}

func TestBuildOmitsUnavailableServicesAndSetupData(t *testing.T) {
	info := ServerBannerInfo{AppName: "redxt", Version: "1", AppMode: "production", StartupDatetime: "time", URLs: []string{"http://example.test"}, Lang: "en"}
	banner := Build(info)
	if len(banner.Groups) != 3 || len(banner.Groups[2]) != 2 {
		t.Fatalf("banner groups contain unavailable services: %+v", banner.Groups)
	}
	if len(banner.After) != 0 {
		t.Fatalf("setup lines appeared after setup was complete: %q", banner.After)
	}
}
