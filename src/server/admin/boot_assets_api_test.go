package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestBootAssetAdminAPIUploadReadAndRevoke(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	h.dataDir = t.TempDir()
	h.config.Server.PXE.MaxUploadBytes = config.ByteSize(1024)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/boot-assets"

	var body bytes.Buffer
	multipartWriter := multipart.NewWriter(&body)
	file, err := multipartWriter.CreateFormFile("file", "loader.efi")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("PXE loader")); err != nil {
		t.Fatal(err)
	}
	if err := multipartWriter.WriteField("name", "UEFI loader"); err != nil {
		t.Fatal(err)
	}
	if err := multipartWriter.Close(); err != nil {
		t.Fatal(err)
	}
	upload := httptest.NewRequest(http.MethodPost, base, &body)
	upload.Header.Set("Authorization", "Bearer "+token)
	upload.Header.Set("Content-Type", multipartWriter.FormDataContentType())
	response := httptest.NewRecorder()
	api.ServeHTTP(response, upload)
	if response.Code != http.StatusCreated || strings.Contains(response.Body.String(), "storage_key") {
		t.Fatalf("POST boot asset = %d %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool      `json:"ok"`
		Data BootAsset `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || !envelope.OK || envelope.Data.ID < 1 || envelope.Data.Name != "UEFI loader" || envelope.Data.State != "published" || envelope.Data.VerificationStatus != "verified" {
		t.Fatalf("uploaded asset envelope = %+v, error = %v", envelope, err)
	}
	storedAsset, err := h.svc.store.BootAssetByID(context.Background(), envelope.Data.ID, true)
	if err != nil {
		t.Fatalf("read stored asset metadata: %v", err)
	}
	assetPath := filepath.Join(h.dataDir, "boot", "assets", filepath.FromSlash(storedAsset.StorageKey))
	if _, err := os.Stat(assetPath); err != nil {
		t.Fatalf("stored asset file is missing: %v", err)
	}

	get := httptest.NewRequest(http.MethodGet, base+"/"+strconv.FormatInt(envelope.Data.ID, 10), nil)
	get.Header.Set("Authorization", "Bearer "+token)
	read := httptest.NewRecorder()
	api.ServeHTTP(read, get)
	if read.Code != http.StatusOK || strings.Contains(read.Body.String(), "storage_key") {
		t.Fatalf("GET boot asset = %d %s", read.Code, read.Body.String())
	}

	content := httptest.NewRequest(http.MethodGet, base+"/"+strconv.FormatInt(envelope.Data.ID, 10)+"/content", nil)
	content.Header.Set("Authorization", "Bearer "+token)
	contentResponse := httptest.NewRecorder()
	api.ServeHTTP(contentResponse, content)
	wantContent := []byte("PXE loader")
	digest := sha256.Sum256(wantContent)
	if contentResponse.Code != http.StatusOK || !bytes.Equal(contentResponse.Body.Bytes(), wantContent) ||
		contentResponse.Header().Get("X-Content-SHA256") != hex.EncodeToString(digest[:]) ||
		contentResponse.Header().Get("X-Content-Length") != strconv.Itoa(len(wantContent)) ||
		contentResponse.Header().Get("Content-Length") != strconv.Itoa(len(wantContent)) {
		t.Fatalf("GET boot asset content = %d headers=%v body=%q", contentResponse.Code, contentResponse.Header(), contentResponse.Body.Bytes())
	}
	ranged := httptest.NewRequest(http.MethodGet, base+"/"+strconv.FormatInt(envelope.Data.ID, 10)+"/content", nil)
	ranged.Header.Set("Authorization", "Bearer "+token)
	ranged.Header.Set("Range", "bytes=0-2")
	rangeResponse := httptest.NewRecorder()
	api.ServeHTTP(rangeResponse, ranged)
	if rangeResponse.Code != http.StatusPartialContent || rangeResponse.Body.String() != "PXE" {
		t.Fatalf("GET boot asset range = %d body=%q", rangeResponse.Code, rangeResponse.Body.String())
	}

	remove := httptest.NewRequest(http.MethodDelete, base+"/"+strconv.FormatInt(envelope.Data.ID, 10), nil)
	remove.Header.Set("Authorization", "Bearer "+token)
	removed := httptest.NewRecorder()
	api.ServeHTTP(removed, remove)
	if removed.Code != http.StatusOK {
		t.Fatalf("DELETE boot asset = %d %s", removed.Code, removed.Body.String())
	}
	if _, err := os.Stat(assetPath); !os.IsNotExist(err) {
		t.Fatalf("revoked asset file still exists, stat error = %v", err)
	}
	asset, err := h.svc.store.BootAssetByID(context.Background(), envelope.Data.ID, true)
	if err != nil || asset.State != "revoked" {
		t.Fatalf("revoked asset state = %+v, error = %v", asset, err)
	}
	revokedContent := httptest.NewRequest(http.MethodGet, base+"/"+strconv.FormatInt(envelope.Data.ID, 10)+"/content", nil)
	revokedContent.Header.Set("Authorization", "Bearer "+token)
	revokedResponse := httptest.NewRecorder()
	api.ServeHTTP(revokedResponse, revokedContent)
	if revokedResponse.Code != http.StatusNotFound {
		t.Fatalf("GET revoked boot asset content = %d, want 404", revokedResponse.Code)
	}
}
