package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

func writeReleaseBundle(t *testing.T, dir string, assets map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var checksums strings.Builder
	for filename, body := range assets {
		if err := os.WriteFile(filepath.Join(dir, filename), body, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		fmt.Fprintf(&checksums, "%s  %s\n", hex.EncodeToString(sum[:]), filename)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(checksums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBuildAutodiscoveryPublishesOnlyVerifiedCompanionBinaries(t *testing.T) {
	dataDir := t.TempDir()
	cliBundle := filepath.Join(dataDir, "cli")
	agentBundle := filepath.Join(dataDir, "agent")
	writeReleaseBundle(t, cliBundle, map[string][]byte{
		paths.ProjectName() + "-cli-linux-amd64": []byte("cli-release"),
	})
	writeReleaseBundle(t, agentBundle, map[string][]byte{
		paths.ProjectName() + "-agent-linux-amd64": []byte("agent-release"),
	})
	o := testOptions(t)
	o.Paths.Data = dataDir
	req := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	doc := BuildAutodiscovery(o, req)
	if got := doc.CLIVersions["linux-amd64"]; got.Version != "1.2.3" || got.SHA256 == "" {
		t.Fatalf("CLI version = %#v, want verified linux-amd64 release", got)
	}
	if got := doc.AgentVersions["linux-amd64"]; got.Version != "1.2.3" || got.SHA256 == "" {
		t.Fatalf("agent version = %#v, want verified linux-amd64 release", got)
	}
	if _, ok := doc.CLIVersions["darwin-amd64"]; ok {
		t.Fatal("published a platform binary that is not present")
	}

	if err := os.WriteFile(filepath.Join(cliBundle, paths.ProjectName()+"-cli-linux-amd64"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc = BuildAutodiscovery(o, req)
	if _, ok := doc.CLIVersions["linux-amd64"]; ok {
		t.Fatal("published binary with a checksum mismatch")
	}
}

func TestCLIBinaryDownloadVerifiesBearerWhenConfigured(t *testing.T) {
	dataDir := t.TempDir()
	filename := paths.ProjectName() + "-cli-linux-amd64"
	body := []byte("verified cli binary")
	writeReleaseBundle(t, filepath.Join(dataDir, "cli"), map[string][]byte{filename: body})
	o := testOptions(t)
	o.Paths.Data = dataDir
	o.Config.CLI.BinaryDownload.RequireAuth = true
	var auditEvent string
	var auditDetails map[string]any
	o.VerifyBinaryToken = func(_ context.Context, token, scope string) bool {
		return token == "valid-token" && scope == ""
	}
	o.BinaryDownloadAudit = func(event string, details map[string]any) {
		auditEvent = event
		auditDetails = details
	}
	handler := NewCLIBinaryHandler(o)

	unauthorized := httptest.NewRequest(http.MethodGet, "/cli/binaries/"+filename, nil)
	unauthorized.SetPathValue("filename", filename)
	unauthorizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("missing Bearer status = %d, want 401", unauthorizedResponse.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/cli/binaries/"+filename, nil)
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer valid-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(body) {
		t.Fatalf("download status/body = %d/%q, want 200/%q", response.Code, response.Body.String(), body)
	}
	if response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("authenticated download cache policy = %q", response.Header().Get("Cache-Control"))
	}
	if auditEvent != "cli.update_started" || auditDetails["os_arch"] != "linux-amd64" || auditDetails["version"] != "1.2.3" {
		t.Fatalf("download audit = %q, %#v; want cli.update_started for linux-amd64 version 1.2.3", auditEvent, auditDetails)
	}
}

func TestBinaryDownloadRequiresAValidVersionManifest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		remove  bool
	}{
		{name: "missing", remove: true},
		{name: "invalid", version: "../release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			filename := paths.ProjectName() + "-cli-linux-amd64"
			bundle := filepath.Join(dataDir, "cli")
			writeReleaseBundle(t, bundle, map[string][]byte{filename: []byte("release")})
			if tc.remove {
				if err := os.Remove(filepath.Join(bundle, "version.txt")); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(bundle, "version.txt"), []byte(tc.version), 0o600); err != nil {
				t.Fatal(err)
			}
			o := testOptions(t)
			o.Paths.Data = dataDir
			request := httptest.NewRequest(http.MethodGet, "/cli/binaries/"+filename, nil)
			request.SetPathValue("filename", filename)
			response := httptest.NewRecorder()
			NewCLIBinaryHandler(o).ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("download status = %d, want 404", response.Code)
			}
		})
	}
}

func TestAgentBinaryDownloadRequiresAgentScope(t *testing.T) {
	dataDir := t.TempDir()
	filename := paths.ProjectName() + "-agent-linux-amd64"
	writeReleaseBundle(t, filepath.Join(dataDir, "agent"), map[string][]byte{filename: []byte("agent binary")})
	o := testOptions(t)
	o.Paths.Data = dataDir
	var requestedScope string
	o.VerifyBinaryToken = func(_ context.Context, token, scope string) bool {
		requestedScope = scope
		return token == "valid-token" && scope == "agent"
	}
	request := httptest.NewRequest(http.MethodGet, "/agent/binaries/"+filename, nil)
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer valid-token")
	response := httptest.NewRecorder()
	NewAgentBinaryHandler(o).ServeHTTP(response, request)
	if response.Code != http.StatusOK || requestedScope != "agent" {
		t.Fatalf("agent download status/scope = %d/%q, want 200/agent", response.Code, requestedScope)
	}
}

func TestUserAgentBinaryDownloadRequiresUserOwnedAgentToken(t *testing.T) {
	dataDir := t.TempDir()
	filename := paths.ProjectName() + "-agent-linux-amd64"
	writeReleaseBundle(t, filepath.Join(dataDir, "agent"), map[string][]byte{filename: []byte("agent binary")})
	o := testOptions(t)
	o.Paths.Data = dataDir
	userToken, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		t.Fatal(err)
	}
	orgToken, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		t.Fatal(err)
	}
	o.VerifyBinaryToken = func(_ context.Context, token, scope string) bool {
		return token == userToken && scope == "agent"
	}
	request := httptest.NewRequest(http.MethodGet, "/users/agents/agent/binaries/"+filename, nil)
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer "+userToken)
	response := httptest.NewRecorder()
	NewUserAgentBinaryHandler(o).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("user agent download status = %d, want 200", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/users/agents/agent/binaries/"+filename, nil)
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer "+orgToken)
	response = httptest.NewRecorder()
	NewUserAgentBinaryHandler(o).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("org token on user agent download status = %d, want 401", response.Code)
	}
}

func TestOrgAgentBinaryDownloadRequiresMatchingOrganizationAgentToken(t *testing.T) {
	dataDir := t.TempDir()
	filename := paths.ProjectName() + "-agent-linux-amd64"
	writeReleaseBundle(t, filepath.Join(dataDir, "agent"), map[string][]byte{filename: []byte("agent binary")})
	o := testOptions(t)
	o.Paths.Data = dataDir
	orgToken, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		t.Fatal(err)
	}
	o.VerifyOrgAgentBinaryToken = func(_ context.Context, token, slug string) bool {
		return token == orgToken && slug == "acme"
	}
	request := httptest.NewRequest(http.MethodGet, "/orgs/acme/agents/agent/binaries/"+filename, nil)
	request.SetPathValue("slug", "acme")
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer "+orgToken)
	response := httptest.NewRecorder()
	NewOrgAgentBinaryHandler(o).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "agent binary" {
		t.Fatalf("matching org agent binary download = %d %q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/orgs/other/agents/agent/binaries/"+filename, nil)
	request.SetPathValue("slug", "other")
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer "+orgToken)
	response = httptest.NewRecorder()
	NewOrgAgentBinaryHandler(o).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("org token on mismatched organization route = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/orgs/acme/agents/agent/binaries/"+filename, nil)
	request.SetPathValue("slug", "acme")
	request.SetPathValue("filename", filename)
	request.Header.Set("Authorization", "Bearer "+userToken)
	response = httptest.NewRecorder()
	NewOrgAgentBinaryHandler(o).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("user token on org agent download = %d, want 401", response.Code)
	}
}
