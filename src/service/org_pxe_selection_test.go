package service

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestOrgPXEArchitectureMatchingUsesClientPreferenceAndFirmware(t *testing.T) {
	tests := []struct {
		name         string
		architecture string
		firmware     string
		client       []uint16
		want         bool
	}{
		{name: "BIOS x86", architecture: "x86", firmware: "bios", client: []uint16{0}, want: true},
		{name: "UEFI x86", architecture: "x86", firmware: "uefi", client: []uint16{6}, want: true},
		{name: "UEFI amd64 preference", architecture: "amd64", firmware: "uefi", client: []uint16{0, 9}, want: true},
		{name: "UEFI arm", architecture: "arm", firmware: "uefi", client: []uint16{11}, want: true},
		{name: "UEFI arm64", architecture: "arm64", firmware: "uefi", client: []uint16{12}, want: true},
		{name: "BIOS and UEFI do not cross-match", architecture: "x86", firmware: "bios", client: []uint16{6}},
		{name: "unknown architecture", architecture: "amd64", firmware: "uefi", client: []uint16{65000}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			profile := store.OrgBootProfile{Architecture: test.architecture, Firmware: test.firmware}
			if got := orgPXEProfileMatches(profile, test.client); got != test.want {
				t.Fatalf("orgPXEProfileMatches() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestOrgPXEBootPathAndIPv6URLRequireSafeConfiguredPath(t *testing.T) {
	for _, path := range []string{"../escape.efi", "/absolute.efi", `dir\\boot.efi`, "dir/./boot.efi"} {
		profile := store.OrgBootProfile{BootSelection: json.RawMessage(`{"path":` + jsonString(path) + `}`)}
		if _, ok := OrgPXEBootPath(profile); ok {
			t.Fatalf("unsafe boot path %q was accepted", path)
		}
	}
	profile := store.OrgBootProfile{BootSelection: json.RawMessage(`{"path":"boot/bootaa64.efi"}`)}
	bootPath, ok := OrgPXEBootPath(profile)
	if !ok || bootPath != "boot/bootaa64.efi" {
		t.Fatalf("OrgPXEBootPath() = %q, %v", bootPath, ok)
	}
	requestPath, ok := OrgPXETFTPPath(12, bootPath)
	if !ok || requestPath != "profiles/12/boot/bootaa64.efi" {
		t.Fatalf("OrgPXETFTPPath() = %q, %v", requestPath, ok)
	}
	bootURL, ok := orgPXEBootURL(netip.MustParseAddr("2001:db8::5"), requestPath)
	if !ok || bootURL != "tftp://[2001:db8::5]/profiles/12/boot/bootaa64.efi" {
		t.Fatalf("orgPXEBootURL() = %q, %v", bootURL, ok)
	}
	if _, ok := orgPXEBootURL(netip.MustParseAddr("fe80::1"), bootPath); ok {
		t.Fatal("link-local address without an interface zone was accepted")
	}
}

func TestOrgPXEWindowsISOSelectionValidationAndFormUpdate(t *testing.T) {
	valid := json.RawMessage(`{"path":"ipxe.efi","windows_iso_asset_id":12}`)
	if err := validateOrgPXEBootSelection(valid); err != nil {
		t.Fatalf("valid Windows ISO selection rejected: %v", err)
	}
	if assetID, ok := OrgPXEWindowsISOAssetID(valid); !ok || assetID != 12 {
		t.Fatalf("OrgPXEWindowsISOAssetID() = (%d, %v), want (12, true)", assetID, ok)
	}
	for _, selection := range []string{
		`{"windows_iso_asset_id":0}`,
		`{"windows_iso_asset_id":-1}`,
		`{"windows_iso_asset_id":"12"}`,
		`{"windows_iso_asset_id":12.5}`,
	} {
		if err := validateOrgPXEBootSelection(json.RawMessage(selection)); err == nil {
			t.Errorf("invalid Windows ISO selection %s was accepted", selection)
		}
	}
	updated, err := OrgPXESelectionWithWindowsISO(json.RawMessage(`{"path":"ipxe.efi"}`), 44)
	if err != nil {
		t.Fatalf("set Windows ISO selection: %v", err)
	}
	if assetID, ok := OrgPXEWindowsISOAssetID(updated); !ok || assetID != 44 {
		t.Fatalf("updated Windows ISO selection = %s, asset ID (%d, %v)", updated, assetID, ok)
	}
	cleared, err := OrgPXESelectionWithWindowsISO(updated, 0)
	if err != nil {
		t.Fatalf("clear Windows ISO selection: %v", err)
	}
	if _, ok := OrgPXEWindowsISOAssetID(cleared); ok {
		t.Fatalf("cleared selection retained a Windows ISO: %s", cleared)
	}
	if _, err := OrgPXESelectionWithWindowsISO(json.RawMessage(`{"path":"boot.efi","path":"other.efi"}`), 0); err == nil {
		t.Fatal("duplicate boot selection key was accepted")
	}
}

func TestOrgDHCPPXEOptionsUseMatchingProfileAndExplicitServerAddress(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "pxe-selection-owner")
	org := newOrg(t, svc, owner.ID, "pxe-selection-org")
	profile, err := svc.CreateOrgBootProfile(ctx, org.ID, owner.ID, OrgBootProfileInput{
		Name: "UEFI x64", AssetID: 9, Architecture: "amd64", Firmware: "uefi",
		BootSelection: json.RawMessage(`{"path":"boot/bootx64.efi"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	profileID := profile.ID
	scope := store.OrgDHCPScope{OrgID: org.ID, BootProfileID: &profileID}
	serverV4 := netip.MustParseAddr("192.0.2.1")
	responseV4 := &dhcpv4.Packet{Options: make(map[byte][]byte)}
	if err := svc.appendOrgDHCPv4PXEOptions(ctx, responseV4, scope, []uint16{0, 9}, serverV4, false); err != nil {
		t.Fatal(err)
	}
	wantPath := "profiles/" + strconv.FormatInt(profile.ID, 10) + "/boot/bootx64.efi"
	if string(responseV4.Options[dhcpv4.OptionBootfileName]) != wantPath ||
		!responseV4.SIAddr.Equal(serverV4.AsSlice()) {
		t.Fatalf("DHCPv4 PXE reply = siaddr %v, options %#v", responseV4.SIAddr, responseV4.Options)
	}
	responseV6 := &dhcpv6.Packet{}
	serverV6 := netip.MustParseAddr("2001:db8::1")
	if err := svc.appendOrgDHCPv6PXEOption(ctx, responseV6, scope, []uint16{9}, serverV6, false); err != nil {
		t.Fatal(err)
	}
	wantURL := "tftp://[2001:db8::1]/" + wantPath
	if len(responseV6.Options) != 1 || responseV6.Options[0].Code != dhcpv6.OptionBootfileURL || string(responseV6.Options[0].Data) != wantURL {
		t.Fatalf("DHCPv6 PXE options = %#v, want boot URL %q", responseV6.Options, wantURL)
	}
	responseMismatch := &dhcpv4.Packet{Options: make(map[byte][]byte)}
	if err := svc.appendOrgDHCPv4PXEOptions(ctx, responseMismatch, scope, []uint16{6}, serverV4, false); err != nil {
		t.Fatal(err)
	}
	if responseMismatch.SIAddr != nil || len(responseMismatch.Options[dhcpv4.OptionBootfileName]) != 0 {
		t.Fatalf("nonmatching architecture received PXE data: %#v", responseMismatch)
	}
}

func TestOrgDHCPv4IPXEWindowsProfileUsesResolvedScriptURL(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "pxe-ipxe-owner")
	org := newOrg(t, svc, owner.ID, "pxe-ipxe-org")
	profile, err := svc.CreateOrgBootProfile(ctx, org.ID, owner.ID, OrgBootProfileInput{
		Name: "Windows 11", AssetID: 9, Architecture: "amd64", Firmware: "uefi",
		BootSelection: json.RawMessage(`{"path":"ipxe-x64.efi","windows_iso_asset_id":17}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.buildURL = func(path string) string { return "https://boot.example" + path }
	profileID := profile.ID
	scope := store.OrgDHCPScope{OrgID: org.ID, BootProfileID: &profileID}
	response := &dhcpv4.Packet{Options: make(map[byte][]byte)}
	if err := svc.appendOrgDHCPv4PXEOptions(ctx, response, scope, []uint16{9}, netip.MustParseAddr("192.0.2.1"), true); err != nil {
		t.Fatal(err)
	}
	want := "https://boot.example/pxeboot/" + strconv.FormatInt(profile.ID, 10) + "/windows.ipxe"
	if string(response.Options[dhcpv4.OptionBootfileName]) != want {
		t.Fatalf("iPXE boot filename = %q, want %q", response.Options[dhcpv4.OptionBootfileName], want)
	}
	svc.buildURL = nil
	withoutOrigin := &dhcpv4.Packet{Options: make(map[byte][]byte)}
	if err := svc.appendOrgDHCPv4PXEOptions(ctx, withoutOrigin, scope, []uint16{9}, netip.MustParseAddr("192.0.2.1"), true); err != nil {
		t.Fatal(err)
	}
	if len(withoutOrigin.Options[dhcpv4.OptionBootfileName]) != 0 {
		t.Fatalf("Windows PXE data advertised without a resolved URL origin: %#v", withoutOrigin.Options)
	}
	if assetID, ok := OrgPXEWindowsISOAssetID(profile.BootSelection); !ok || assetID != 17 {
		t.Fatalf("OrgPXEWindowsISOAssetID() = (%d, %v), want (17, true)", assetID, ok)
	}
}

func TestOrgDHCPv6IPXEWindowsProfileUsesResolvedScriptURL(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "pxe-ipv6-ipxe-owner")
	org := newOrg(t, svc, owner.ID, "pxe-ipv6-ipxe-org")
	profile, err := svc.CreateOrgBootProfile(ctx, org.ID, owner.ID, OrgBootProfileInput{
		Name: "Windows ARM64", AssetID: 9, Architecture: "arm64", Firmware: "uefi",
		BootSelection: json.RawMessage(`{"path":"ipxe-arm64.efi","windows_iso_asset_id":17}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.buildURL = func(path string) string { return "https://boot.example" + path }
	profileID := profile.ID
	scope := store.OrgDHCPScope{OrgID: org.ID, BootProfileID: &profileID}
	response := &dhcpv6.Packet{}
	if err := svc.appendOrgDHCPv6PXEOption(ctx, response, scope, []uint16{12}, netip.MustParseAddr("2001:db8::1"), true); err != nil {
		t.Fatal(err)
	}
	want := "https://boot.example/pxeboot/" + strconv.FormatInt(profile.ID, 10) + "/windows.ipxe"
	if len(response.Options) != 1 || response.Options[0].Code != dhcpv6.OptionBootfileURL || string(response.Options[0].Data) != want {
		t.Fatalf("iPXE DHCPv6 boot option = %#v, want %q", response.Options, want)
	}
}

func TestOrgDHCPScopeRequiresSafeBootProfilePath(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "pxe-path-owner")
	org := newOrg(t, svc, owner.ID, "pxe-path-org")
	profile, err := svc.CreateOrgBootProfile(ctx, org.ID, owner.ID, OrgBootProfileInput{
		Name: "UEFI x64", AssetID: 9, Architecture: "amd64", Firmware: "uefi",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
		BootProfileID: &profile.ID,
	}); err == nil {
		t.Fatal("scope accepted a boot profile without a selected boot path")
	}
	if _, err := svc.UpdateOrgBootProfile(ctx, org.ID, owner.ID, profile.ID, OrgBootProfilePatch{
		BootSelection: json.RawMessage(`{"path":"boot/bootx64.efi"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
		BootProfileID: &profile.ID,
	}); err != nil {
		t.Fatalf("scope with configured boot path: %v", err)
	}
}

func jsonString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
