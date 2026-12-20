package admin

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/template"
)

func TestAdminAgentAPIRegistrationHeartbeatReportAndScope(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	signingKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Agents.SigningKey = signingKey
	createAdmin(t, svc, setupToken)
	admin, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatalf("PrimaryAdmin: %v", err)
	}
	accountToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	_, err = database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope)
		 VALUES (?, ?, 'agent-test-account', ?, ?, ?)`, string(security.OwnerAdmin), admin.ID,
		security.HashToken(accountToken), security.TokenPrefixDisplay(accountToken), string(security.ScopeGlobal))
	if err != nil {
		t.Fatalf("insert account token: %v", err)
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/agents"
	call := func(method, path, bearer, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	created := call(http.MethodPost, base, accountToken, `{"name":"edge"}`)
	if created.Code != http.StatusOK || created.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST agent token: status=%d body=%s", created.Code, created.Body.String())
	}
	var tokenResult struct {
		Data struct {
			Token   string `json:"token"`
			Scope   string `json:"scope"`
			AgentID string `json:"agent_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &tokenResult); err != nil || tokenResult.Data.Token == "" || tokenResult.Data.Scope != "agent" || tokenResult.Data.AgentID == "" {
		t.Fatalf("agent token response=%s error=%v", created.Body.String(), err)
	}
	if response := call(http.MethodGet, base+"/policy?after_seq=0", tokenResult.Data.Token, ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unregistered agent policy poll status=%d body=%s, want 401", response.Code, response.Body.String())
	}
	registration := `{"hostname":"edge-01.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60,"tags":["production"],"display_name":"edge-01"}`
	registered := call(http.MethodPost, base+"/register", tokenResult.Data.Token, registration)
	if registered.Code != http.StatusOK || !strings.Contains(registered.Body.String(), `"scope": "admin"`) || !strings.Contains(registered.Body.String(), `"signing_key"`) {
		t.Fatalf("POST register: status=%d body=%s", registered.Code, registered.Body.String())
	}
	if second := call(http.MethodPost, base+"/register", tokenResult.Data.Token, registration); second.Code != http.StatusConflict {
		t.Fatalf("second registration status=%d body=%s, want 409", second.Code, second.Body.String())
	}
	frozenLastUsed := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`UPDATE tokens SET last_used_at = ? WHERE token_hash = ?`, database.FormatTime(frozenLastUsed), security.HashToken(tokenResult.Data.Token)); err != nil {
		t.Fatalf("set agent token last-used time: %v", err)
	}
	policy := call(http.MethodGet, base+"/policy?after_seq=0", tokenResult.Data.Token, "")
	var policyResult struct {
		Data []json.RawMessage `json:"data"`
	}
	if policy.Code != http.StatusOK || policy.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(policy.Body.Bytes(), &policyResult) != nil || len(policyResult.Data) != 0 {
		t.Fatalf("GET empty agent policy: status=%d body=%s", policy.Code, policy.Body.String())
	}
	if _, err := h.QueueAgentInstruction(context.Background(), tokenResult.Data.AgentID, "undeclared", json.RawMessage(`{}`), time.Now().UTC().Add(time.Hour)); err == nil {
		t.Fatal("QueueAgentInstruction accepted an undeclared instruction type")
	}
	nextPrivateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	nextPublicKey, nextKeyID, err := security.AgentSigningPublicKey(nextPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	rolloverBody, err := json.Marshal(map[string]string{
		"kid": nextKeyID, "public_key": base64.RawURLEncoding.EncodeToString(nextPublicKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	sequence, err := h.QueueAgentInstruction(context.Background(), tokenResult.Data.AgentID, "key_rollover", rolloverBody, time.Now().UTC().Add(time.Hour))
	if err != nil || sequence != 1 {
		t.Fatalf("QueueAgentInstruction = %d, %v; want sequence 1", sequence, err)
	}
	policy = call(http.MethodGet, base+"/policy?after_seq=0", tokenResult.Data.Token, "")
	if policy.Code != http.StatusOK || json.Unmarshal(policy.Body.Bytes(), &policyResult) != nil || len(policyResult.Data) != 1 {
		t.Fatalf("GET queued agent policy: status=%d body=%s", policy.Code, policy.Body.String())
	}
	var signed security.SignedAgentInstruction
	if err := json.Unmarshal(policyResult.Data[0], &signed); err != nil {
		t.Fatalf("decode queued instruction: %v", err)
	}
	var registrationResult struct {
		Data struct {
			SigningKey struct {
				KeyID     string `json:"kid"`
				PublicKey string `json:"public_key"`
			} `json:"signing_key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(registered.Body.Bytes(), &registrationResult); err != nil {
		t.Fatalf("decode registration signing key: %v", err)
	}
	if _, err := security.VerifyAgentInstruction(signed, map[string]string{
		registrationResult.Data.SigningKey.KeyID: registrationResult.Data.SigningKey.PublicKey,
	}); err != nil {
		t.Fatalf("queued instruction signature verification: %v", err)
	}
	policy = call(http.MethodGet, base+"/policy?after_seq=1", tokenResult.Data.Token, "")
	if policy.Code != http.StatusOK || json.Unmarshal(policy.Body.Bytes(), &policyResult) != nil || len(policyResult.Data) != 0 {
		t.Fatalf("GET policy after queued sequence: status=%d body=%s", policy.Code, policy.Body.String())
	}
	var lastUsed any
	if err := database.QueryRowContext(context.Background(), svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&lastUsed) },
		`SELECT last_used_at FROM tokens WHERE token_hash = ?`, security.HashToken(tokenResult.Data.Token)); err != nil {
		t.Fatalf("read agent token last-used time: %v", err)
	}
	if got := database.ScanTime(lastUsed); !got.Equal(frozenLastUsed) {
		t.Fatalf("policy GET changed agent token last-used time to %s", got)
	}
	if invalid := call(http.MethodGet, base+"/policy?after_seq=-1", tokenResult.Data.Token, ""); invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy sequence status=%d body=%s, want 400", invalid.Code, invalid.Body.String())
	}
	heartbeat := call(http.MethodPost, base+"/heartbeat", tokenResult.Data.Token, `{"uptime_seconds":30,"interval_seconds":45,"version":"1.0.1"}`)
	if heartbeat.Code != http.StatusOK || !strings.Contains(heartbeat.Body.String(), `"status": "online"`) {
		t.Fatalf("POST heartbeat: status=%d body=%s", heartbeat.Code, heartbeat.Body.String())
	}
	report := call(http.MethodPost, base+"/report", tokenResult.Data.Token,
		`{"samples":[{"recorded_at":"2026-01-02T03:04:05Z","cpu_percent":12.5,"custom_metrics":{"dns_queries":7}}]}`)
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), `"accepted": 1`) {
		t.Fatalf("POST report: status=%d body=%s", report.Code, report.Body.String())
	}
	if agents := call(http.MethodGet, base, accountToken, ""); agents.Code != http.StatusOK || !strings.Contains(agents.Body.String(), "edge-01") {
		t.Fatalf("GET agents: status=%d body=%s", agents.Code, agents.Body.String())
	}
	var listResult struct {
		Data struct {
			Agents []struct {
				ID   string `json:"agent_id"`
				Name string `json:"name"`
			} `json:"agents"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(agentsBody(api, base, accountToken)), &listResult); err != nil || len(listResult.Data.Agents) != 1 {
		t.Fatalf("decode agent list: %#v, error=%v", listResult, err)
	}
	agentID := listResult.Data.Agents[0].ID
	agentName := listResult.Data.Agents[0].Name
	if detail := call(http.MethodGet, base+"/"+agentName, accountToken, ""); detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), agentID) {
		t.Fatalf("GET agent: status=%d body=%s", detail.Code, detail.Body.String())
	}
	if metrics := call(http.MethodGet, base+"/"+agentName+"/metrics?limit=10", accountToken, ""); metrics.Code != http.StatusOK || !strings.Contains(metrics.Body.String(), "samples") {
		t.Fatalf("GET agent metrics: status=%d body=%s", metrics.Code, metrics.Body.String())
	}
	if updated := call(http.MethodPatch, base+"/"+agentName, accountToken, `{"name":"edge-renamed","tags":["dns"]}`); updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "edge-renamed") {
		t.Fatalf("PATCH agent: status=%d body=%s", updated.Code, updated.Body.String())
	}
	agentName = "edge-renamed"
	rotated := call(http.MethodPost, base+"/"+agentName+"/token", accountToken, "")
	var newToken struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if rotated.Code != http.StatusOK || rotated.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(rotated.Body.Bytes(), &newToken) != nil || newToken.Data.Token == "" {
		t.Fatalf("POST token regeneration: status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	if old := call(http.MethodPost, base+"/heartbeat", tokenResult.Data.Token, `{"uptime_seconds":31,"interval_seconds":45}`); old.Code != http.StatusUnauthorized {
		t.Fatalf("old token heartbeat status=%d body=%s, want 401", old.Code, old.Body.String())
	}
	if removed := call(http.MethodDelete, base+"/"+agentName, accountToken, ""); removed.Code != http.StatusOK {
		t.Fatalf("DELETE agent: status=%d body=%s", removed.Code, removed.Body.String())
	}
	if forbidden := call(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/ssl", tokenResult.Data.Token, ""); forbidden.Code != http.StatusUnauthorized {
		t.Fatalf("agent token used on SSL API: status=%d body=%s, want 401", forbidden.Code, forbidden.Body.String())
	}
}

func TestPostgresAgentRotationPolicyPollAcrossServerConnections(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	h, svc, setupToken := newTestHandler(t, nil)
	localServerDB := svc.serverDB
	firstDB, err := database.Open(config.Database{Type: database.DriverPostgres, URL: dsn}, t.TempDir(), database.ServerDBFile, "server")
	if err != nil {
		t.Fatal(err)
	}
	secondDB, err := database.Open(config.Database{Type: database.DriverPostgres, URL: dsn}, t.TempDir(), database.ServerDBFile, "server")
	if err != nil {
		_ = firstDB.Close()
		t.Fatal(err)
	}
	defer func() {
		svc.serverDB = localServerDB
		_ = secondDB.Close()
		_ = firstDB.Close()
	}()
	if err := database.EnsureServerSchema(ctx, firstDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	svc.serverDB = firstDB
	createAdmin(t, svc, setupToken)
	oldKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Agents.SigningKey = oldKey
	adminRecord, err := svc.store.PrimaryAdmin(ctx)
	if err != nil {
		t.Fatalf("PrimaryAdmin: %v", err)
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/agents"
	call := func(handler http.Handler, method, path, bearer, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	createdAgent, err := svc.CreateAgentToken(ctx, adminRecord.ID, "rotation-edge", nil)
	if err != nil {
		t.Fatalf("CreateAgentToken: %v", err)
	}
	registered := call(api, http.MethodPost, base+"/register", createdAgent.Secret,
		`{"hostname":"rotation-edge.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60}`)
	if registered.Code != http.StatusOK {
		t.Fatalf("register agent: status=%d body=%s", registered.Code, registered.Body.String())
	}
	rollover, err := BuildAgentSigningKeyRollover(ctx, firstDB, oldKey, newKey)
	if err != nil || len(rollover) != 1 {
		t.Fatalf("BuildAgentSigningKeyRollover = %d batches, %v; want one enrolled agent", len(rollover), err)
	}
	if err := database.AppendAgentInstructionBatches(ctx, firstDB, rollover); err != nil {
		t.Fatalf("append rollover instruction: %v", err)
	}
	svc.serverDB = secondDB
	secondConfig := config.DefaultConfig()
	secondConfig.Server.Agents.SigningKey = newKey
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	secondHandler, err := New(Options{Service: svc, Config: secondConfig, Templates: pages})
	if err != nil {
		t.Fatalf("New second server handler: %v", err)
	}
	secondAPI := jsonAPIForTest(secondHandler)
	secondBase := secondConfig.APIBasePath() + secondConfig.AdminBasePath() + "/agents"
	policy := call(secondAPI, http.MethodGet, secondBase+"/policy?after_seq=0", createdAgent.Secret, "")
	var result struct {
		Data []json.RawMessage `json:"data"`
	}
	if policy.Code != http.StatusOK || json.Unmarshal(policy.Body.Bytes(), &result) != nil || len(result.Data) != 1 {
		t.Fatalf("rotation policy poll through second connection: status=%d body=%s", policy.Code, policy.Body.String())
	}
	_, newKeyID, err := security.AgentSigningPublicKey(newKey)
	if err != nil || policy.Header().Get("X-Redxt-Agent-Signing-Key-ID") != newKeyID {
		t.Fatalf("second handler signing-key header = %q, %v; want %q", policy.Header().Get("X-Redxt-Agent-Signing-Key-ID"), err, newKeyID)
	}
}

func agentsBody(api http.Handler, base, token string) string {
	req := httptest.NewRequest(http.MethodGet, base, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	return response.Body.String()
}
