package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/template"
)

func TestAgentPolicyRotationPollsFromSeparateServerProcess(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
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
	adminRecord, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatalf("PrimaryAdmin: %v", err)
	}
	createdAgent, err := svc.CreateAgentToken(context.Background(), adminRecord.ID, "process-edge", nil)
	if err != nil {
		t.Fatalf("CreateAgentToken: %v", err)
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/agents"
	registration := httptest.NewRequest(http.MethodPost, base+"/register", strings.NewReader(
		`{"hostname":"process-edge.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60}`))
	registration.Header.Set("Authorization", "Bearer "+createdAgent.Secret)
	registration.Header.Set("Content-Type", "application/json")
	registered := httptest.NewRecorder()
	api.ServeHTTP(registered, registration)
	if registered.Code != http.StatusOK {
		t.Fatalf("register agent: status=%d body=%s", registered.Code, registered.Body.String())
	}
	rollover, err := BuildAgentSigningKeyRollover(context.Background(), svc.serverDB, oldKey, newKey)
	if err != nil || len(rollover) != 1 {
		t.Fatalf("BuildAgentSigningKeyRollover = %d batches, %v; want one enrolled agent", len(rollover), err)
	}
	if err := database.AppendAgentInstructionBatches(context.Background(), svc.serverDB, rollover); err != nil {
		t.Fatalf("append rollover instruction: %v", err)
	}

	serverPath := svc.serverDB.Path()
	usersPath := svc.store.db.Path()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAgentPolicyPollProcessHelper$")
	cmd.Env = append(os.Environ(),
		"REDXT_AGENT_PROCESS_HELPER=1",
		"REDXT_AGENT_PROCESS_SERVER_DB="+serverPath,
		"REDXT_AGENT_PROCESS_USERS_DB="+usersPath,
		"REDXT_AGENT_PROCESS_TOKEN="+createdAgent.Secret,
		"REDXT_AGENT_PROCESS_SIGNING_KEY="+newKey,
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("separate server process failed to read the queued rotation policy: %v\n%s", err, output)
	}
}

func TestAgentPolicyPollProcessHelper(t *testing.T) {
	if os.Getenv("REDXT_AGENT_PROCESS_HELPER") != "1" {
		return
	}
	serverPath := os.Getenv("REDXT_AGENT_PROCESS_SERVER_DB")
	usersPath := os.Getenv("REDXT_AGENT_PROCESS_USERS_DB")
	serverDB, err := database.Open(config.Database{}, filepath.Dir(serverPath), filepath.Base(serverPath), "server")
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	usersDB, err := database.Open(config.Database{}, filepath.Dir(usersPath), filepath.Base(usersPath), "users")
	if err != nil {
		t.Fatalf("open users database: %v", err)
	}
	defer func() { _ = usersDB.Close() }()
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Agents.SigningKey = os.Getenv("REDXT_AGENT_PROCESS_SIGNING_KEY")
	h, err := New(Options{Service: NewService(usersDB, serverDB), Config: cfg, Templates: pages})
	if err != nil {
		t.Fatalf("New separate process handler: %v", err)
	}
	api := jsonAPIForTest(h)
	path := cfg.APIBasePath() + cfg.AdminBasePath() + "/agents/policy?after_seq=0"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+os.Getenv("REDXT_AGENT_PROCESS_TOKEN"))
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	var result struct {
		Data []json.RawMessage `json:"data"`
	}
	_, expectedKeyID, keyErr := security.AgentSigningPublicKey(cfg.Server.Agents.SigningKey)
	if keyErr != nil || response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
		len(result.Data) != 1 || response.Header().Get("X-Redxt-Agent-Signing-Key-ID") != expectedKeyID {
		t.Fatalf("policy poll from separate process: status=%d body=%s key_id=%q expected=%q error=%v",
			response.Code, response.Body.String(), response.Header().Get("X-Redxt-Agent-Signing-Key-ID"), expectedKeyID, keyErr)
	}
}
