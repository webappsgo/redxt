package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"github.com/webappsgo/redxt/src/server/store"
)

func orgPXEProfileMatches(profile store.OrgBootProfile, architectures []uint16) bool {
	for _, architecture := range architectures {
		matched := false
		switch architecture {
		case 0:
			matched = profile.Architecture == "x86" && profile.Firmware == "bios"
		case 6:
			matched = profile.Architecture == "x86" && profile.Firmware == "uefi"
		case 9:
			matched = profile.Architecture == "amd64" && profile.Firmware == "uefi"
		case 11:
			matched = profile.Architecture == "arm" && profile.Firmware == "uefi"
		case 12:
			matched = profile.Architecture == "arm64" && profile.Firmware == "uefi"
		}
		if matched {
			return true
		}
	}
	return false
}

func OrgPXEBootPath(profile store.OrgBootProfile) (string, bool) {
	selection, err := decodeOrgDHCPOptionObject(profile.BootSelection)
	if err != nil {
		return "", false
	}
	pathValue, exists := selection["path"]
	if !exists {
		return "", false
	}
	var bootPath string
	if err := json.Unmarshal(pathValue, &bootPath); err != nil || !validOrgPXERelativePath(bootPath) {
		return "", false
	}
	return bootPath, true
}

// OrgPXEWindowsISOAssetID returns the optional published ISO asset reference.
func OrgPXEWindowsISOAssetID(selectionJSON json.RawMessage) (int64, bool) {
	selection, err := decodeOrgDHCPOptionObject(selectionJSON)
	if err != nil {
		return 0, false
	}
	value, exists := selection["windows_iso_asset_id"]
	if !exists {
		return 0, false
	}
	var assetID int64
	if err := json.Unmarshal(value, &assetID); err != nil || assetID < 1 {
		return 0, false
	}
	return assetID, true
}

// OrgPXESelectionWithWindowsISO sets or removes the Windows ISO asset reference.
func OrgPXESelectionWithWindowsISO(selectionJSON json.RawMessage, assetID int64) (json.RawMessage, error) {
	if len(bytes.TrimSpace(selectionJSON)) == 0 {
		selectionJSON = json.RawMessage(`{}`)
	}
	selection, err := decodeOrgDHCPOptionObject(selectionJSON)
	if err != nil {
		return nil, err
	}
	if assetID < 0 {
		return nil, errors.New("windows ISO asset ID cannot be negative")
	}
	if assetID == 0 {
		delete(selection, "windows_iso_asset_id")
	} else {
		encodedID, err := json.Marshal(assetID)
		if err != nil {
			return nil, err
		}
		selection["windows_iso_asset_id"] = encodedID
	}
	encoded, err := json.Marshal(selection)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func OrgPXETFTPPath(profileID int64, bootPath string) (string, bool) {
	if profileID < 1 || !validOrgPXERelativePath(bootPath) {
		return "", false
	}
	return fmt.Sprintf("profiles/%d/%s", profileID, bootPath), true
}

func validateOrgPXEBootSelection(raw json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == `{}` {
		return nil
	}
	selection, err := decodeOrgDHCPOptionObject(raw)
	if err != nil {
		return err
	}
	if _, exists := selection["windows_iso_asset_id"]; exists {
		if _, ok := OrgPXEWindowsISOAssetID(raw); !ok {
			return errors.New("windows ISO asset ID must be a positive integer")
		}
	}
	pathValue, exists := selection["path"]
	if !exists {
		return nil
	}
	var bootPath string
	if err := json.Unmarshal(pathValue, &bootPath); err != nil || !validOrgPXERelativePath(bootPath) {
		return errors.New("boot selection path must be a safe relative file path")
	}
	return nil
}

func validOrgPXERelativePath(value string) bool {
	return value != "" && value != "." && !strings.Contains(value, `\`) &&
		!strings.ContainsRune(value, '\x00') && fs.ValidPath(value) && path.Clean(value) == value
}

func orgPXEBootURL(address netip.Addr, bootPath string) (string, bool) {
	if !address.IsValid() || !address.Is6() || address.Is4In6() || address.IsUnspecified() ||
		address.IsMulticast() || address.IsLinkLocalUnicast() || !validOrgPXERelativePath(bootPath) {
		return "", false
	}
	host := address.String()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: "tftp", Host: host, Path: "/" + bootPath}).String(), true
}
