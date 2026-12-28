package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestOrgBootProfileAPIEnforcesOwnershipAndReturnsSafeAssetMetadata(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	ownerCookie := ts.account(t, "bootprofileapiowner")
	var ownerID int64
	if err := ts.db.QueryRowContext(context.Background(), `SELECT id FROM users WHERE username = ?`, "bootprofileapiowner").Scan(&ownerID); err != nil {
		t.Fatalf("read owner ID: %v", err)
	}
	if _, err := ts.svc.CreateOrg(context.Background(), ownerID, service.CreateOrgInput{Slug: "boot-profile-api", Name: "Boot Profile API"}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	now := database.FormatTime(time.Now().UTC())
	if _, err := ts.serverDB.ExecContext(context.Background(), `INSERT INTO boot_assets
		(name, original_filename, storage_key, size_bytes, sha256, source_kind, source_host, state, verification_status, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"UEFI loader", "bootx64.efi", "objects/boot-profile-test", 15, strings.Repeat("a", 64), "import", "images.example.test", "published", "verified", "admin-1", now, now); err != nil {
		t.Fatalf("insert published asset fixture: %v", err)
	}
	var assetID int64
	if err := ts.serverDB.QueryRowContext(context.Background(), `SELECT id FROM boot_assets WHERE storage_key = ?`, "objects/boot-profile-test").Scan(&assetID); err != nil {
		t.Fatalf("read asset ID: %v", err)
	}
	if _, err := ts.serverDB.ExecContext(context.Background(), `INSERT INTO boot_assets
		(name, original_filename, storage_key, size_bytes, sha256, source_kind, source_host, state, verification_status, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"Windows installer", "windows.iso", "objects/windows-iso-test", 32, strings.Repeat("b", 64), "upload", "", "published", "verified", "admin-1", now, now); err != nil {
		t.Fatalf("insert Windows ISO fixture: %v", err)
	}
	var windowsISOID int64
	if err := ts.serverDB.QueryRowContext(context.Background(), `SELECT id FROM boot_assets WHERE storage_key = ?`, "objects/windows-iso-test").Scan(&windowsISOID); err != nil {
		t.Fatalf("read Windows ISO asset ID: %v", err)
	}
	base := ts.base + "/orgs/boot-profile-api/boot-profiles"
	addPage := ts.do(t, http.MethodGet, "/orgs/boot-profile-api/boot-profiles/add", nil, ownerCookie)
	if addPage.Code != http.StatusOK || !strings.Contains(addPage.Body.String(), "UEFI loader") || !strings.Contains(addPage.Body.String(), "Windows installer") || !strings.Contains(addPage.Body.String(), `name="windows_iso_asset_id"`) {
		t.Fatalf("boot profile add page = %d %s", addPage.Code, addPage.Body.String())
	}
	created := ts.do(t, http.MethodPost, base, url.Values{
		"name": {"UEFI network boot"}, "asset_id": {strconv.FormatInt(assetID, 10)}, "architecture": {"amd64"}, "firmware": {"uefi"},
		"boot_selection": {`{"path":"bootx64.efi"}`}, "access_policy": {`{}`},
	}, ownerCookie)
	if created.Code != http.StatusBadRequest {
		t.Fatalf("form-encoded API request unexpectedly accepted: %d %s", created.Code, created.Body.String())
	}
	invalidWindowsISO, _ := json.Marshal(map[string]any{
		"name": "Invalid Windows profile", "asset_id": assetID, "architecture": "amd64", "firmware": "uefi",
		"boot_selection": map[string]any{"path": "bootx64.efi", "windows_iso_asset_id": assetID}, "access_policy": map[string]string{},
	})
	invalidResponse := ts.doJSON(t, http.MethodPost, base, string(invalidWindowsISO), ownerCookie)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("profile accepted non-ISO Windows media: %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	requestBody, _ := json.Marshal(map[string]any{
		"name": "UEFI network boot", "asset_id": assetID, "architecture": "amd64", "firmware": "uefi",
		"boot_selection": map[string]any{"path": "bootx64.efi", "windows_iso_asset_id": windowsISOID}, "access_policy": map[string]string{},
	})
	request := ts.doJSON(t, http.MethodPost, base, string(requestBody), ownerCookie)
	if request.Code != http.StatusOK || strings.Contains(request.Body.String(), "storage_key") || strings.Contains(request.Body.String(), "created_by") {
		t.Fatalf("create profile response = %d %s", request.Code, request.Body.String())
	}
	var createdBody struct {
		Data struct {
			store.OrgBootProfile
			Asset struct {
				Name string `json:"name"`
				SHA  string `json:"sha256"`
			} `json:"asset"`
			WindowsISO *struct {
				Name string `json:"name"`
			} `json:"windows_iso_asset"`
		} `json:"data"`
	}
	if err := json.Unmarshal(request.Body.Bytes(), &createdBody); err != nil || createdBody.Data.ID < 1 || createdBody.Data.Asset.Name != "UEFI loader" || createdBody.Data.Asset.SHA != strings.Repeat("a", 64) || createdBody.Data.WindowsISO == nil || createdBody.Data.WindowsISO.Name != "Windows installer" {
		t.Fatalf("created profile response decode = %+v, error = %v", createdBody, err)
	}
	profileID := createdBody.Data.ID
	detailPath := base + "/" + strconv.FormatInt(profileID, 10)
	detailPage := ts.do(t, http.MethodGet, "/orgs/boot-profile-api/boot-profiles/"+strconv.FormatInt(profileID, 10), nil, ownerCookie)
	if detailPage.Code != http.StatusOK || !strings.Contains(detailPage.Body.String(), "bootx64.efi") || !strings.Contains(detailPage.Body.String(), "name=\"boot_selection\"") {
		t.Fatalf("boot profile detail page = %d %s", detailPage.Code, detailPage.Body.String())
	}
	otherCookie := ts.account(t, "bootprofileapiforeign")
	foreign := ts.do(t, http.MethodGet, detailPath, nil, otherCookie)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign profile status = %d, want 404: %s", foreign.Code, foreign.Body.String())
	}
	patch := ts.doJSON(t, http.MethodPatch, detailPath, `{"name":"Updated boot profile"}`, ownerCookie)
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), "Updated boot profile") {
		t.Fatalf("profile PATCH = %d %s", patch.Code, patch.Body.String())
	}
	removed := ts.do(t, http.MethodDelete, detailPath, nil, ownerCookie)
	if removed.Code != http.StatusOK || !strings.Contains(removed.Body.String(), `"deleted": true`) {
		t.Fatalf("profile DELETE = %d %s", removed.Code, removed.Body.String())
	}
}
