package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBootAssetsAdminPageUsesLocaleAndUTCDateTime(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	asset, err := svc.store.CreateBootAsset(context.Background(), BootAsset{
		Name: "Rescue image", OriginalFilename: "rescue.iso", StorageKey: "sha256/ab/rescue.iso",
		SizeBytes: 1024, SHA256: strings.Repeat("a", 64), SourceKind: "upload", CreatedBy: "1",
	})
	if err != nil {
		t.Fatalf("CreateBootAsset: %v", err)
	}
	if err := svc.store.SetBootAssetState(context.Background(), asset.ID, "published", "verified"); err != nil {
		t.Fatalf("SetBootAssetState: %v", err)
	}
	createdAt := "2026-01-05T19:04:07Z"
	if _, err := svc.serverDB.Exec(`UPDATE boot_assets SET created_at = ?, updated_at = ? WHERE id = ?`, createdAt, createdAt, asset.ID); err != nil {
		t.Fatalf("set boot asset timestamp: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/boot-assets", nil)
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	for _, want := range []string{`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 14:04:07 EST", "1 Kilobyte"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Fatalf("boot asset page missing %q: status=%d body=%s", want, response.Code, response.Body.String())
		}
	}
}
