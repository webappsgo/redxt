package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestPXEBootAssetDeliveryUsesProfileSelectionAndAccessPolicy(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	ts.account(t, "pxedeliveryowner")
	var ownerID int64
	if err := ts.db.QueryRowContext(context.Background(), `SELECT id FROM users WHERE username = ?`, "pxedeliveryowner").Scan(&ownerID); err != nil {
		t.Fatalf("read owner ID: %v", err)
	}
	org, err := ts.svc.CreateOrg(context.Background(), ownerID, service.CreateOrgInput{Slug: "pxe-delivery", Name: "PXE Delivery"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	dataDir := projectScopedTempDir(t)
	tassetDir := filepath.Join(dataDir, "boot", "assets", "objects")
	if err := os.MkdirAll(tassetDir, 0o700); err != nil {
		t.Fatalf("create asset root: %v", err)
	}
	assets := map[string][]byte{
		"bootx64.efi": []byte("UEFI boot image bytes"),
		"rescue.iso":  []byte("rescue media bytes"),
	}
	assetIDs := make(map[string]int64)
	for filename, content := range assets {
		digest := sha256.Sum256(content)
		key := "objects/" + hex.EncodeToString(digest[:])
		if err := os.WriteFile(filepath.Join(tassetDir, strings.TrimPrefix(key, "objects/")), content, 0o600); err != nil {
			t.Fatalf("write %s: %v", filename, err)
		}
		now := database.FormatTime(time.Now().UTC())
		if _, err := ts.serverDB.ExecContext(context.Background(), `INSERT INTO boot_assets
			(name, original_filename, storage_key, size_bytes, sha256, source_kind, source_host, state, verification_status, created_by, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 'upload', '', 'published', 'verified', 'test', ?, ?)`,
			filename, filename, key, len(content), hex.EncodeToString(digest[:]), now, now); err != nil {
			t.Fatalf("insert %s catalog entry: %v", filename, err)
		}
		var assetID int64
		if err := ts.serverDB.QueryRowContext(context.Background(), `SELECT id FROM boot_assets WHERE storage_key = ?`, key).Scan(&assetID); err != nil {
			t.Fatalf("read %s asset ID: %v", filename, err)
		}
		assetIDs[filename] = assetID
	}
	profileIDs := make(map[string]int64)
	for filename, assetID := range assetIDs {
		selection := map[string]any{"path": filename}
		if filename == "bootx64.efi" {
			selection["windows_iso_asset_id"] = assetIDs["rescue.iso"]
		}
		selectionJSON, err := json.Marshal(selection)
		if err != nil {
			t.Fatalf("marshal %s selection: %v", filename, err)
		}
		profile, err := ts.svc.CreateOrgBootProfile(context.Background(), org.ID, ownerID, service.OrgBootProfileInput{
			Name: filename, AssetID: assetID, Architecture: "amd64", Firmware: "uefi",
			BootSelection: selectionJSON,
			AccessPolicy:  json.RawMessage(`{"cidrs":["192.168.10.0/24"]}`),
		})
		if err != nil {
			t.Fatalf("CreateOrgBootProfile(%s): %v", filename, err)
		}
		profileIDs[filename] = profile.ID
	}
	ts.handler.dataDir = dataDir
	clientIP := "192.168.10.42"
	ts.handler.clientIP = func(*http.Request) string { return clientIP }
	ts.handler.publicURLs = urlvars.New(urlvars.Options{Domain: "example.com", ProjectName: "redxt"})

	request := httptest.NewRequest(http.MethodGet, "/pxeboot/"+strconv.FormatInt(profileIDs["bootx64.efi"], 10)+"/bootx64.efi", nil)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(assets["bootx64.efi"]) {
		t.Fatalf("asset GET = %d %q", response.Code, response.Body.String())
	}
	if response.Header().Get("Content-Disposition") != `attachment; filename=bootx64.efi` ||
		response.Header().Get("X-Content-Type-Options") != "nosniff" ||
		response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unsafe download headers: %v", response.Header())
	}
	windowsProfileID := strconv.FormatInt(profileIDs["bootx64.efi"], 10)
	scriptRequest := httptest.NewRequest(http.MethodGet, "http://example.com/pxeboot/"+windowsProfileID+"/windows.ipxe", nil)
	windowsProfile, err := ts.svc.OrgBootProfile(context.Background(), org.ID, ownerID, profileIDs["bootx64.efi"])
	if err != nil {
		t.Fatalf("read Windows profile: %v", err)
	}
	if isoID, configured := service.OrgPXEWindowsISOAssetID(windowsProfile.BootSelection); !configured || isoID != assetIDs["rescue.iso"] {
		t.Fatalf("profile Windows ISO selection = (%d, %v), want asset %d", isoID, configured, assetIDs["rescue.iso"])
	}
	if _, err := ts.svc.BootProfileForHTTPDelivery(context.Background(), windowsProfile.ID, net.ParseIP(clientIP)); err != nil {
		t.Fatalf("Windows profile denied allowed source: %v", err)
	}
	if _, ok := ts.handler.windowsISOAsset(scriptRequest, windowsProfile); !ok {
		t.Fatal("published Windows ISO was not resolved from the profile")
	}
	scriptResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(scriptResponse, scriptRequest)
	wantScript := "#!ipxe\nsanboot --drive 0x80 --no-describe http://example.com/pxeboot/" + windowsProfileID + "/windows.iso\n"
	if scriptResponse.Code != http.StatusOK || scriptResponse.Body.String() != wantScript || scriptResponse.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("Windows iPXE script = %d %q", scriptResponse.Code, scriptResponse.Body.String())
	}
	windowsISORequest := httptest.NewRequest(http.MethodGet, "/pxeboot/"+windowsProfileID+"/windows.iso", nil)
	windowsISOResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(windowsISOResponse, windowsISORequest)
	if windowsISOResponse.Code != http.StatusOK || windowsISOResponse.Body.String() != string(assets["rescue.iso"]) {
		t.Fatalf("Windows ISO delivery = %d %q", windowsISOResponse.Code, windowsISOResponse.Body.String())
	}
	headRequest := httptest.NewRequest(http.MethodHead, "/pxeboot/"+strconv.FormatInt(profileIDs["bootx64.efi"], 10)+"/bootx64.efi", nil)
	headResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(headResponse, headRequest)
	if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 {
		t.Fatalf("asset HEAD = %d with %d body bytes", headResponse.Code, headResponse.Body.Len())
	}

	ranged := httptest.NewRequest(http.MethodGet, "/pxeboot/"+strconv.FormatInt(profileIDs["rescue.iso"], 10)+"/rescue.iso", nil)
	ranged.Header.Set("Range", "bytes=0-5")
	rangeResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(rangeResponse, ranged)
	if rangeResponse.Code != http.StatusPartialContent || rangeResponse.Body.String() != "rescue" {
		t.Fatalf("range GET = %d %q", rangeResponse.Code, rangeResponse.Body.String())
	}

	for _, path := range []string{
		"/pxeboot/" + strconv.FormatInt(profileIDs["bootx64.efi"], 10) + "/rescue.iso",
		"/pxeboot/999999/bootx64.efi",
		"/pxeboot/" + strconv.FormatInt(profileIDs["bootx64.efi"], 10) + "/",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		ts.mux.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, response.Code)
		}
	}
	for _, path := range []string{
		"/pxeboot/" + strconv.FormatInt(profileIDs["bootx64.efi"], 10) + "/%2e%2e/bootx64.efi",
		"/pxeboot/" + strconv.FormatInt(profileIDs["bootx64.efi"], 10) + "/..%2fbootx64.efi",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		ts.mux.ServeHTTP(response, request)
		if response.Code == http.StatusOK || strings.Contains(response.Body.String(), string(assets["bootx64.efi"])) {
			t.Errorf("GET %s escaped the profile asset path: status=%d body=%q", path, response.Code, response.Body.String())
		}
	}
	post := httptest.NewRecorder()
	ts.mux.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/pxeboot/"+strconv.FormatInt(profileIDs["bootx64.efi"], 10)+"/bootx64.efi", nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("asset POST = %d, want 405", post.Code)
	}

	clientIP = "192.168.11.42"
	denied := httptest.NewRecorder()
	ts.mux.ServeHTTP(denied, httptest.NewRequest(http.MethodGet, "/pxeboot/"+strconv.FormatInt(profileIDs["bootx64.efi"], 10)+"/bootx64.efi", nil))
	if denied.Code != http.StatusNotFound {
		t.Fatalf("outside-policy source status = %d, want 404", denied.Code)
	}
	deniedScript := httptest.NewRecorder()
	ts.mux.ServeHTTP(deniedScript, httptest.NewRequest(http.MethodGet, "/pxeboot/"+windowsProfileID+"/windows.ipxe", nil))
	if deniedScript.Code != http.StatusNotFound {
		t.Fatalf("outside-policy Windows script status = %d, want 404", deniedScript.Code)
	}

	clientIP = "192.168.10.42"
	pxeHost := httptest.NewRequest(http.MethodGet, "http://pxe.example.test/pxeboot/"+strconv.FormatInt(profileIDs["bootx64.efi"], 10)+"/bootx64.efi", nil)
	pxeHostResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(pxeHostResponse, pxeHost)
	if pxeHostResponse.Code != http.StatusOK || pxeHostResponse.Header().Get("Location") != "" {
		t.Fatalf("PXE host asset route status=%d Location=%q", pxeHostResponse.Code, pxeHostResponse.Header().Get("Location"))
	}
}

func TestPXEAssetPathAndStorageKeyRejectTraversal(t *testing.T) {
	dataDir := projectScopedTempDir(t)
	for _, value := range []string{"", ".", "..", "../secret", "EFI/../secret", "/etc/passwd", `EFI\\BOOT\\loader.efi`, "EFI//BOOT/loader.efi"} {
		if validPXERelativePath(value) {
			t.Errorf("validPXERelativePath accepted %q", value)
		}
	}
	for _, key := range []string{"../secret", "objects/../secret", "objects/file/child", `objects\\file`} {
		if file, _, err := openBootAssetFile(dataDir, key); err == nil {
			_ = file.Close()
			t.Errorf("openBootAssetFile accepted unsafe key %q", key)
		}
	}
}

func TestBootProfileDeliveryPathUsesOnlyStringPathSelections(t *testing.T) {
	for _, test := range []struct {
		name      string
		selection string
		want      string
		wantOK    bool
	}{
		{name: "empty selection", selection: `{}`, want: "bootx64.efi", wantOK: true},
		{name: "path absent", selection: `{"architecture":"amd64"}`, want: "bootx64.efi", wantOK: true},
		{name: "configured path", selection: `{"path":"EFI/BOOT/bootx64.efi"}`, want: "EFI/BOOT/bootx64.efi", wantOK: true},
		{name: "wrong path type", selection: `{"path":42}`, wantOK: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := bootProfileDeliveryPath(store.OrgBootProfile{BootSelection: json.RawMessage(test.selection)}, "bootx64.efi")
			if got != test.want || ok != test.wantOK {
				t.Fatalf("bootProfileDeliveryPath() = %q, %v; want %q, %v", got, ok, test.want, test.wantOK)
			}
		})
	}
}

func projectScopedTempDir(t *testing.T) string {
	t.Helper()
	projectRoot, err := os.Getwd()
	if err != nil {
		t.Fatalf("read test working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(projectRoot, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(projectRoot)
		if parent == projectRoot {
			t.Fatal("could not locate project root")
		}
		projectRoot = parent
	}
	spec, err := os.ReadFile(filepath.Join(projectRoot, "IDEA.md"))
	if err != nil {
		t.Fatalf("read project variables: %v", err)
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(spec), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	projectOrg, internalName := values["internal_org"], values["internal_name"]
	if projectOrg == "" {
		projectOrg = values["project_org"]
	}
	if internalName == "" {
		internalName = values["project_name"]
	}
	if projectOrg == "" || internalName == "" {
		t.Fatal("IDEA.md must define the project org and internal name")
	}
	tempRoot := os.Getenv("TMPDIR")
	if tempRoot == "" {
		home := os.Getenv("HOME")
		if home == "" {
			t.Fatal("HOME is required when TMPDIR is unset")
		}
		tempRoot = filepath.Join(home, ".local", "tmp")
	}
	runsDir := filepath.Join(tempRoot, projectOrg, internalName, "runs")
	if err := os.MkdirAll(runsDir, 0o755); err != nil {
		t.Fatalf("create project test temp root: %v", err)
	}
	dir, err := os.MkdirTemp(runsDir, internalName+"-")
	if err != nil {
		t.Fatalf("create project test temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
