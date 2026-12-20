package startup

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	serverhandler "github.com/webappsgo/redxt/src/server/handler"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/tftp"
)

func TestFetchClusterBootAssetVerifiesBeforeAtomicPublication(t *testing.T) {
	dataDir := clusterBootAssetsTestDir(t)
	storageKey := "objects/00112233445566778899aabbccddeeff"
	target := filepath.Join(dataDir, "boot", "assets", filepath.FromSlash(storageKey))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old verified object"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := []byte("new published object")
	digest := sha256.Sum256(content)
	asset := admin.BootAsset{ID: 7, StorageKey: storageKey, SizeBytes: int64(len(content)), SHA256: hex.EncodeToString(digest[:])}
	requestToken := "shared-operator-token"
	validResponse := atomic.Bool{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+requestToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Content-SHA256", asset.SHA256)
		w.Header().Set("X-Content-Length", strconv.Itoa(len(content)))
		responseBody := []byte(strings.Repeat("x", len(content)))
		if validResponse.Load() {
			responseBody = content
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(responseBody)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(responseBody)
	}))
	defer server.Close()
	if err := fetchClusterBootAsset(context.Background(), server.Client(), server.URL, requestToken, asset, dataDir); err == nil {
		t.Fatal("fetchClusterBootAsset accepted content with the wrong size and digest")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "old verified object" {
		t.Fatalf("failed transfer changed existing object: content=%q err=%v", got, err)
	}
	validResponse.Store(true)
	if err := fetchClusterBootAsset(context.Background(), server.Client(), server.URL, requestToken, asset, dataDir); err != nil {
		t.Fatalf("fetchClusterBootAsset: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil || string(got) != string(content) {
		t.Fatalf("published object content=%q err=%v", got, err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("published object mode=%v err=%v, want 0600", info.Mode().Perm(), err)
	}
}

func TestClusterBootAssetDownloadServesThroughProfileTFTP(t *testing.T) {
	dataDir := clusterBootAssetsTestDir(t)
	content := []byte("clustered PXE loader")
	digest := sha256.Sum256(content)
	asset := admin.BootAsset{
		ID: 23, StorageKey: "objects/00112233445566778899aabbccddeeff",
		SizeBytes: int64(len(content)), SHA256: hex.EncodeToString(digest[:]),
		State: "published", VerificationStatus: "verified",
	}
	const token = "cluster-operator-token"
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Content-SHA256", asset.SHA256)
		w.Header().Set("X-Content-Length", strconv.Itoa(len(content)))
		_, _ = w.Write(content)
	}))
	defer peer.Close()
	if err := fetchClusterBootAsset(context.Background(), peer.Client(), peer.URL, token, asset, dataDir); err != nil {
		t.Fatalf("fetch published peer asset: %v", err)
	}

	assetRoot, err := tftp.OpenAssetRoot(dataDir)
	if err != nil {
		t.Fatalf("open asset root: %v", err)
	}
	defer func() { _ = assetRoot.Close() }()
	policy, err := tftp.ParseSourcePolicy([]string{"all"})
	if err != nil {
		t.Fatalf("parse TFTP policy: %v", err)
	}
	profile := store.OrgBootProfile{
		ID: 12, AssetID: asset.ID, Enabled: true,
		BootSelection: json.RawMessage(`{"path":"boot/loader.efi"}`),
	}
	catalog := pxeCatalogOpener{
		dataDir: dataDir, profiles: tftpCatalogProfileStub{profile: profile},
		assets: tftpCatalogAssetStub{asset: asset},
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TFTP UDP socket: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &tftp.Server{Assets: assetRoot, Catalog: catalog, Policy: policy, Timeout: time.Second}
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(ctx, listener) }()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TFTP client socket: %v", err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := []byte{0, 1}
	request = append(request, []byte("profiles/12/boot/loader.efi")...)
	request = append(request, 0)
	request = append(request, []byte("octet")...)
	request = append(request, 0)
	if _, err := client.WriteTo(request, listener.LocalAddr()); err != nil {
		t.Fatalf("send profile RRQ: %v", err)
	}
	response := make([]byte, 2048)
	n, transferAddr, err := client.ReadFrom(response)
	if err != nil {
		t.Fatalf("receive profile TFTP data: %v", err)
	}
	packet := response[:n]
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != 3 ||
		binary.BigEndian.Uint16(packet[2:4]) != 1 || string(packet[4:]) != string(content) {
		t.Fatalf("clustered TFTP response = %v, want DATA block 1 with peer content", packet)
	}
	if _, err := client.WriteTo([]byte{0, 4, 0, 1}, transferAddr); err != nil {
		t.Fatalf("acknowledge final TFTP data: %v", err)
	}
	cancel()
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("TFTP server exit: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TFTP server did not stop after cancellation")
	}
}

func TestClusterBootAssetDownloadServesThroughProfileHTTP(t *testing.T) {
	ctx := context.Background()
	root := clusterBootAssetsTestDir(t)
	dbDir := filepath.Join(root, "db")
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dbDir)
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	usersDB, err := database.OpenUsers(config.Database{Type: database.DriverSQLite}, dbDir)
	if err != nil {
		t.Fatalf("open users database: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("ensure server schema: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatalf("ensure users schema: %v", err)
	}

	content := []byte("clustered HTTP PXE loader")
	digest := sha256.Sum256(content)
	asset := admin.BootAsset{
		ID: 41, StorageKey: "objects/102132435465768798a9bacbdcedfe0f",
		SizeBytes: int64(len(content)), SHA256: hex.EncodeToString(digest[:]),
		OriginalFilename: "bootx64.efi", State: "published", VerificationStatus: "verified",
	}
	const token = "cluster-operator-token"
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Content-SHA256", asset.SHA256)
		w.Header().Set("X-Content-Length", strconv.Itoa(len(content)))
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		_, _ = w.Write(content)
	}))
	defer peer.Close()
	transport, ok := peer.Client().Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("test peer client does not verify TLS certificates")
	}
	dataDir := filepath.Join(root, "node-data")
	if err := fetchClusterBootAsset(ctx, peer.Client(), peer.URL, token, asset, dataDir); err != nil {
		t.Fatalf("fetch asset from HTTPS cluster peer: %v", err)
	}

	now := database.FormatTime(time.Now().UTC())
	if _, err := serverDB.ExecContext(ctx, `INSERT INTO boot_assets
		(name, original_filename, storage_key, size_bytes, sha256, source_kind, source_host,
		 state, verification_status, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'upload', '', 'published', 'verified', 'test', ?, ?)`,
		"clustered loader", asset.OriginalFilename, asset.StorageKey, asset.SizeBytes, asset.SHA256, now, now); err != nil {
		t.Fatalf("insert shared asset metadata: %v", err)
	}
	if err := serverDB.QueryRowContext(ctx, `SELECT id FROM boot_assets WHERE storage_key = ?`, asset.StorageKey).Scan(&asset.ID); err != nil {
		t.Fatalf("read shared asset ID: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Server.Users.Enabled = true
	cfg.Server.Users.Registration.Mode = "open"
	cfg.Server.Users.Registration.RequireEmailVerification = false
	cfg.Server.Orgs.Enabled = true
	cfg.Server.Orgs.Creation.Mode = "open"
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("generate service encryption key: %v", err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatalf("create service encryption cipher: %v", err)
	}
	svc, err := service.New(service.Options{
		Store: store.New(usersDB), ServerDB: serverDB, Config: cfg, Cipher: cipher, DataDir: dataDir,
	})
	if err != nil {
		t.Fatalf("create service: %v", err)
	}
	account, err := svc.Register(ctx, service.RegisterInput{
		Username: "pxehttpowner", Email: "pxehttpowner@example.test", Password: "VeryStrongPassword1!",
	})
	if err != nil {
		t.Fatalf("register profile owner: %v", err)
	}
	org, err := store.New(usersDB).OrgBySlug(ctx, account.Username)
	if err != nil {
		t.Fatalf("read profile owner's personal organization: %v", err)
	}
	profile, err := svc.CreateOrgBootProfile(ctx, org.ID, account.ID, service.OrgBootProfileInput{
		Name: "clustered HTTP loader", AssetID: asset.ID, Architecture: "amd64", Firmware: "uefi",
		BootSelection: json.RawMessage(`{"path":"bootx64.efi"}`),
		AccessPolicy:  json.RawMessage(`{"cidrs":["198.51.100.0/24"]}`),
	})
	if err != nil {
		t.Fatalf("create boot profile: %v", err)
	}

	publicHandler, err := serverhandler.New(serverhandler.Options{
		Service: svc, Config: cfg, AdminService: admin.NewService(usersDB, serverDB), DataDir: dataDir,
		ClientIP: func(*http.Request) string { return "198.51.100.24" },
	})
	if err != nil {
		t.Fatalf("create HTTP handler: %v", err)
	}
	mux := http.NewServeMux()
	for _, prefix := range publicHandler.WebPrefixes() {
		mux.Handle(prefix, publicHandler.Web())
	}
	request := httptest.NewRequest(http.MethodGet, "/pxeboot/"+strconv.FormatInt(profile.ID, 10)+"/bootx64.efi", nil)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(content) {
		t.Fatalf("profile HTTP delivery = %d %q, want 200 and bytes fetched from cluster peer", response.Code, response.Body.String())
	}
}

func clusterBootAssetsTestDir(t *testing.T) string {
	t.Helper()
	root := os.Getenv("TMPDIR")
	if root == "" {
		root = filepath.Join(os.Getenv("HOME"), ".local", "tmp")
	}
	base := filepath.Join(root, "webappsgo", "redxt", "runs")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "redxt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestClusterBootAssetFailureStopsTFTPUntilRecovery(t *testing.T) {
	assetDir := filepath.Join(clusterBootAssetsTestDir(t), "tftp", "assets")
	if err := os.MkdirAll(assetDir, 0o700); err != nil {
		t.Fatalf("create TFTP asset directory: %v", err)
	}
	assets, err := tftp.OpenAssetRoot(assetDir)
	if err != nil {
		t.Fatalf("open TFTP asset root: %v", err)
	}
	policy, err := tftp.ParseSourcePolicy([]string{"all"})
	if err != nil {
		t.Fatalf("parse TFTP policy: %v", err)
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for TFTP: %v", err)
	}
	service, err := tftp.Start(context.Background(), listener, &tftp.Server{Assets: assets, Policy: policy})
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		t.Fatalf("start TFTP service: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.TFTP.Enabled = true
	server := &Server{TFTP: service, Config: cfg, clusterBootAssetsRequired: true}
	server.clusterBootAssetsReady.Store(true)
	server.tftpHealthReady.Store(true)

	if err := server.applyClusterBootAssetSyncResult(context.Background(), errors.New("peer sync failed"), nil); err == nil {
		t.Fatal("cluster asset synchronization failure was ignored")
	}
	if server.clusterBootAssetsReady.Load() || server.tftpHealthReady.Load() || server.TFTP != nil {
		t.Fatalf("unavailable cluster assets left TFTP ready: assets_ready=%v tftp_ready=%v service=%v", server.clusterBootAssetsReady.Load(), server.tftpHealthReady.Load(), server.TFTP != nil)
	}
	starts := 0
	if err := server.applyClusterBootAssetSyncResult(context.Background(), nil, func(context.Context) error {
		starts++
		return nil
	}); err != nil {
		t.Fatalf("recover cluster asset synchronization: %v", err)
	}
	if !server.clusterBootAssetsReady.Load() || starts != 1 {
		t.Fatalf("recovered cluster assets readiness/start count = %v/%d, want true/1", server.clusterBootAssetsReady.Load(), starts)
	}
}
