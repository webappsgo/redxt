package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestClusterJoinAcceptsClusterAPIKeyWithoutOneTimeToken(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	h.isHTTPS = func(*http.Request) bool { return true }
	h.buildClusterBootstrap = func(context.Context, string, string, string) (security.ClusterBootstrapPayload, error) {
		return security.ClusterBootstrapPayload{}, nil
	}
	key := strings.Repeat("k", 64)
	if _, err := database.InitializeClusterAPIKey(context.Background(), h.svc.serverDB, key); err != nil {
		t.Fatalf("initialize cluster API key: %v", err)
	}
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/nodes/join"
	body := `{"hostname":"node2.example.test","version":"` + version.Version() + `"}`
	request := func(bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		h.API(nil).ServeHTTP(response, req)
		return response
	}
	invalid := request(strings.Repeat("x", 64))
	if invalid.Code != http.StatusUnauthorized {
		t.Fatalf("invalid cluster key join = %d, %s", invalid.Code, invalid.Body.String())
	}
	ready := request(key)
	if ready.Code != http.StatusConflict || !strings.Contains(ready.Body.String(), `"error": "cluster_not_ready"`) {
		t.Fatalf("valid cluster key join on standalone database = %d, %s", ready.Code, ready.Body.String())
	}
}
