package service

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestOrgGitSyncSettingsEncryptCredentialsAndHideThem(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	if err := database.EnsureOrgGitSyncSchema(ctx, svc.store.DB()); err != nil {
		t.Fatalf("EnsureOrgGitSyncSchema: %v", err)
	}
	owner := newUser(t, svc, "git-sync-owner")
	org := newOrg(t, svc, owner.ID, "git-sync-org")
	remote := "https://github.com/example/zones.git"
	branch := "main"
	authType := "token"
	username := "x-access-token"
	secret := "token-secret-never-returned"
	enabled := true
	view, err := svc.UpdateOrgGitSync(ctx, org.ID, owner.ID, OrgGitSyncPatch{
		RemoteURL: &remote, Branch: &branch, AuthType: &authType,
		CredentialUsername: &username, Credential: &secret, Enabled: &enabled,
	})
	if err != nil {
		t.Fatalf("UpdateOrgGitSync: %v", err)
	}
	if !view.CredentialConfigured || view.RemoteURL != remote || view.Branch != branch {
		t.Fatalf("settings view = %#v", view)
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal view: %v", err)
	}
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), username) || strings.Contains(string(encoded), "credential\"") {
		t.Fatalf("settings response disclosed credential data: %s", encoded)
	}
	stored, err := svc.store.OrgGitSyncSettings(ctx, org.ID)
	if err != nil {
		t.Fatalf("OrgGitSyncSettings: %v", err)
	}
	if stored.CredentialEncrypted == secret || stored.CredentialEncrypted == "" {
		t.Fatal("credential was not encrypted before storage")
	}
	decrypted, err := svc.cipher.DecryptString(stored.CredentialEncrypted)
	if err != nil || decrypted != secret {
		t.Fatalf("stored credential decrypt = %q, %v", decrypted, err)
	}
}

func TestGitSyncRemoteAndBranchValidation(t *testing.T) {
	tests := []struct {
		name  string
		url   string
		auth  string
		valid bool
	}{
		{name: "https token", url: "https://git.example.test/org/zones.git", auth: "token", valid: true},
		{name: "ssh", url: "ssh://git@git.example.test/org/zones.git", auth: "ssh", valid: true},
		{name: "embedded credential", url: "https://user:secret@git.example.test/org/zones.git", auth: "token"}, // trufflehog:ignore
		{name: "file transport", url: "file:///tmp/zones.git", auth: "token"},
		{name: "git protocol", url: "git://git.example.test/org/zones.git", auth: "token"},
		{name: "literal address", url: "https://127.0.0.1/org/zones.git", auth: "token"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateGitSyncRemote(test.url, test.auth)
			if (err == nil) != test.valid {
				t.Fatalf("validateGitSyncRemote() error = %v, valid = %t", err, test.valid)
			}
		})
	}
	for branch, valid := range map[string]bool{"main": true, "release/2026": true, "../private": false, "bad..name": false, "a//b": false, "a/": false} {
		if got := validGitBranch(branch); got != valid {
			t.Errorf("validGitBranch(%q) = %t, want %t", branch, got, valid)
		}
	}
}

func TestPushGitZoneFilesCreatesStableBINDCommit(t *testing.T) {
	ctx := context.Background()
	temp := t.TempDir()
	remoteDir := filepath.Join(temp, "remote.git")
	remoteRepo, err := git.PlainInit(remoteDir, true)
	if err != nil {
		t.Fatalf("PlainInit remote: %v", err)
	}
	if err := remoteRepo.Storer.SetReference(plumbing.NewSymbolicReference(plumbing.HEAD, plumbing.NewBranchReferenceName("main"))); err != nil {
		t.Fatalf("set remote HEAD: %v", err)
	}
	remote, err := filepath.Abs(remoteDir)
	if err != nil {
		t.Fatalf("Abs remote: %v", err)
	}
	settings := store.OrgGitSync{RemoteURL: "file://" + filepath.ToSlash(remote), Branch: "main", AuthType: "token", CredentialUsername: "test"}
	files := []store.OrgZoneBindFile{{Path: "example.test.zone", Content: "$ORIGIN example.test.\n$TTL 3600\n"}}
	result, err := pushGitZoneFiles(ctx, temp, settings, "secret", files, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("pushGitZoneFiles: %v", err)
	}
	if result.Status != "pushed" || result.Revision == "" || result.ZoneCount != 1 {
		t.Fatalf("push result = %#v", result)
	}
	remoteRepo, err = git.PlainOpen(remoteDir)
	if err != nil {
		t.Fatalf("PlainOpen remote: %v", err)
	}
	ref, err := remoteRepo.Reference("refs/heads/main", true)
	if err != nil || ref.Hash().String() != result.Revision {
		t.Fatalf("remote main reference = %v, %v; revision = %s", ref, err, result.Revision)
	}
	commit, err := remoteRepo.CommitObject(ref.Hash())
	if err != nil {
		t.Fatalf("CommitObject: %v", err)
	}
	file, err := commit.File("example.test.zone")
	if err != nil {
		t.Fatalf("commit file: %v", err)
	}
	content, err := file.Contents()
	if err != nil || content != files[0].Content {
		t.Fatalf("committed BIND content = %q, %v", content, err)
	}

	unchanged, err := pushGitZoneFiles(ctx, temp, settings, "secret", files, time.Now().UTC())
	if err != nil {
		t.Fatalf("second push: %v", err)
	}
	if unchanged.Status != "unchanged" || unchanged.Revision != result.Revision {
		t.Fatalf("unchanged result = %#v, initial = %#v", unchanged, result)
	}
}

func TestPublicGitIPRejectsPrivateAndReservedAddresses(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.4", "100.64.0.1", "192.0.2.4", "2001:db8::1", "8.8.8.8"} {
		parsed := net.ParseIP(ip)
		want := ip == "8.8.8.8"
		if got := publicGitIP(parsed); got != want {
			t.Errorf("publicGitIP(%q) = %t, want %t", ip, got, want)
		}
	}
}
