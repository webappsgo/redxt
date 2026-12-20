package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/crypto/ssh"
)

var gitBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
var gitZoneFilenamePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

var gitProtocolMu sync.Mutex

// OrgGitSyncView contains credential state but never credential material.
type OrgGitSyncView struct {
	RemoteURL            string     `json:"remote_url"`
	Branch               string     `json:"branch"`
	AuthType             string     `json:"auth_type"`
	CredentialConfigured bool       `json:"credential_configured"`
	PushOnChange         bool       `json:"push_on_change"`
	Enabled              bool       `json:"enabled"`
	LastPushAt           *time.Time `json:"last_push_at,omitempty"`
	LastRevision         string     `json:"last_revision,omitempty"`
	LastError            string     `json:"last_error,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at,omitempty"`
}

// OrgGitSyncPatch is the write-only credential settings contract.
type OrgGitSyncPatch struct {
	RemoteURL          *string `json:"remote_url"`
	Branch             *string `json:"branch"`
	AuthType           *string `json:"auth_type"`
	CredentialUsername *string `json:"credential_username"`
	Credential         *string `json:"credential"`
	ClearCredential    *bool   `json:"clear_credential"`
	PushOnChange       *bool   `json:"push_on_change"`
	Enabled            *bool   `json:"enabled"`
}

// OrgGitSync reads the caller's org-scoped sync state without returning secrets.
func (s *Service) OrgGitSync(ctx context.Context, orgID, actorID int64) (OrgGitSyncView, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return OrgGitSyncView{}, err
	}
	item, err := s.store.OrgGitSyncSettings(ctx, orgID)
	if err != nil {
		return OrgGitSyncView{}, mapStoreErr(err)
	}
	return orgGitSyncView(item), nil
}

// UpdateOrgGitSync saves validated org-scoped settings and encrypts credentials.
func (s *Service) UpdateOrgGitSync(ctx context.Context, orgID, actorID int64, patch OrgGitSyncPatch) (OrgGitSyncView, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return OrgGitSyncView{}, err
	}
	item, err := s.store.OrgGitSyncSettings(ctx, orgID)
	if err != nil {
		return OrgGitSyncView{}, mapStoreErr(err)
	}
	if patch.RemoteURL != nil {
		item.RemoteURL = strings.TrimSpace(*patch.RemoteURL)
	}
	if patch.Branch != nil {
		item.Branch = strings.TrimSpace(*patch.Branch)
	}
	if patch.AuthType != nil {
		item.AuthType = strings.ToLower(strings.TrimSpace(*patch.AuthType))
	}
	if patch.CredentialUsername != nil {
		item.CredentialUsername = strings.TrimSpace(*patch.CredentialUsername)
	}
	if patch.PushOnChange != nil {
		item.PushOnChange = *patch.PushOnChange
	}
	if patch.Enabled != nil {
		item.Enabled = *patch.Enabled
	}
	if patch.ClearCredential != nil && *patch.ClearCredential {
		if patch.Credential != nil {
			return OrgGitSyncView{}, validationError("credential and clear_credential cannot be set together")
		}
		item.CredentialEncrypted = ""
	}
	if patch.Credential != nil {
		if strings.TrimSpace(*patch.Credential) == "" {
			return OrgGitSyncView{}, validationError("credential must not be empty; use clear_credential to remove it")
		}
		if len(*patch.Credential) > 64<<10 {
			return OrgGitSyncView{}, validationError("credential exceeds the 64 KiB limit")
		}
		if s.cipher == nil {
			return OrgGitSyncView{}, ErrDisabled
		}
		item.CredentialEncrypted, err = s.cipher.EncryptString(*patch.Credential)
		if err != nil {
			return OrgGitSyncView{}, err
		}
		item.KeyVersion = s.cipher.Current().Version()
	}
	if item.RemoteURL != "" {
		if err = validateGitSyncRemote(item.RemoteURL, item.AuthType); err != nil {
			return OrgGitSyncView{}, err
		}
	}
	if !validGitBranch(item.Branch) {
		return OrgGitSyncView{}, validationError("branch is not a valid Git branch name")
	}
	if item.AuthType != "ssh" && item.AuthType != "token" {
		return OrgGitSyncView{}, validationError("auth_type must be ssh or token")
	}
	if item.RemoteURL != "" && item.CredentialEncrypted == "" {
		return OrgGitSyncView{}, validationError("a credential is required for the configured remote")
	}
	if item.Enabled && item.RemoteURL == "" {
		return OrgGitSyncView{}, validationError("remote_url is required when Git sync is enabled")
	}
	if item.AuthType == "token" && item.CredentialUsername == "" {
		return OrgGitSyncView{}, validationError("credential_username is required for token authentication")
	}
	if len(item.CredentialUsername) > 128 || strings.ContainsAny(item.CredentialUsername, "\r\n\x00") {
		return OrgGitSyncView{}, validationError("credential_username is invalid")
	}
	if err = s.store.SaveOrgGitSyncSettings(ctx, item); err != nil {
		return OrgGitSyncView{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.git_sync.updated", model.ActorUser, actorID, 0,
		map[string]any{"remote_url": item.RemoteURL, "branch": item.Branch, "auth_type": item.AuthType,
			"enabled": item.Enabled, "push_on_change": item.PushOnChange})
	return orgGitSyncView(item), nil
}

// PushOrgZones exports every active zone as a deterministic BIND file and
// pushes one commit to the configured branch. Failures are persisted for retry
// and returned as failures, never as success.
func (s *Service) PushOrgZones(ctx context.Context, orgID, actorID int64) (map[string]any, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return nil, err
	}
	settings, err := s.store.OrgGitSyncSettings(ctx, orgID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if !settings.Enabled || settings.RemoteURL == "" || settings.CredentialEncrypted == "" {
		return nil, validationError("Git sync is not configured")
	}
	if s.cipher == nil {
		return nil, ErrDisabled
	}
	credential, err := s.cipher.DecryptString(settings.CredentialEncrypted)
	if err != nil {
		return nil, err
	}
	files, err := s.store.OrgZoneBindFiles(ctx, orgID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if err = validateGitSyncRemote(settings.RemoteURL, settings.AuthType); err != nil {
		return nil, err
	}
	if err = validateGitSyncDNS(ctx, settings.RemoteURL); err != nil {
		return nil, err
	}
	result, pushErr := pushGitZoneFiles(ctx, s.dataDir, settings, credential, files, s.clock())
	if pushErr != nil {
		_ = s.store.SetOrgGitSyncResult(ctx, orgID, nil, "", "push failed; retry is available")
		s.audit(ctx, orgID, "org.git_sync.push_failed", model.ActorUser, actorID, 0, nil)
		return nil, errors.New("service: Git sync push failed; retry later")
	}
	var pushedAt *time.Time
	if result.Status == "pushed" {
		pushedAt = &result.PushedAt
	}
	if err = s.store.SetOrgGitSyncResult(ctx, orgID, pushedAt, result.Revision, ""); err != nil {
		return nil, err
	}
	s.audit(ctx, orgID, "org.git_sync.pushed", model.ActorUser, actorID, 0,
		map[string]any{"revision": result.Revision, "zone_count": result.ZoneCount, "status": result.Status})
	response := map[string]any{"revision": result.Revision, "branch": settings.Branch,
		"status": result.Status, "zone_count": result.ZoneCount}
	if result.Status == "pushed" {
		response["pushed_at"] = result.PushedAt
	}
	return response, nil
}

func orgGitSyncView(item store.OrgGitSync) OrgGitSyncView {
	return OrgGitSyncView{RemoteURL: item.RemoteURL, Branch: item.Branch, AuthType: item.AuthType,
		CredentialConfigured: item.CredentialEncrypted != "",
		PushOnChange:         item.PushOnChange, Enabled: item.Enabled, LastPushAt: item.LastPushAt,
		LastRevision: item.LastRevision, LastError: item.LastError, UpdatedAt: item.UpdatedAt}
}

func validGitBranch(value string) bool {
	if !gitBranchPattern.MatchString(value) || strings.Contains(value, "..") ||
		strings.Contains(value, "//") || strings.Contains(value, "@{") ||
		strings.HasSuffix(value, ".") || strings.HasSuffix(value, "/") || strings.HasPrefix(value, "/") {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || strings.HasPrefix(component, ".") || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return true
}

func validateGitSyncRemote(raw, authType string) error {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Hostname() == "" || u.Fragment != "" || u.RawQuery != "" {
		return validationError("remote_url is invalid")
	}
	switch authType {
	case "token":
		if strings.ToLower(u.Scheme) != "https" || u.User != nil {
			return validationError("token authentication requires an HTTPS remote without embedded credentials")
		}
	case "ssh":
		password := ""
		if u.User != nil {
			password, _ = u.User.Password()
		}
		if strings.ToLower(u.Scheme) != "ssh" || password != "" {
			return validationError("SSH authentication requires an ssh:// remote without a password")
		}
		if u.User != nil && !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`).MatchString(u.User.Username()) {
			return validationError("SSH remote username is invalid")
		}
	default:
		return validationError("auth_type must be ssh or token")
	}
	if strings.ContainsAny(u.Path, "\\\r\n\x00") || path.Clean(u.Path) != u.Path || u.Path == "/" {
		return validationError("remote_url path is invalid")
	}
	if port := u.Port(); port != "" {
		portNumber, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return validationError("remote_url port is invalid")
		}
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return validationError("remote_url must use a public DNS hostname")
	}
	return nil
}

func validateGitSyncDNS(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return validationError("remote_url is invalid")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil || len(addresses) == 0 {
		return validationError("remote host could not be resolved")
	}
	for _, address := range addresses {
		if !publicGitIP(address.IP) {
			return validationError("remote host resolves to a non-public address")
		}
	}
	return nil
}

func publicGitIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, cidr := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:10::/28"} {
		_, block, _ := net.ParseCIDR(cidr)
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

func pushGitZoneFiles(ctx context.Context, dataDir string, settings store.OrgGitSync, credential string, files []store.OrgZoneBindFile, at time.Time) (gitPushResult, error) {
	if len(files) == 0 {
		return gitPushResult{}, errors.New("no active zones")
	}
	if dataDir == "" {
		return gitPushResult{}, errors.New("application data directory is unavailable")
	}
	tempRoot := filepath.Join(dataDir, "tmp", "git-sync")
	if err := os.MkdirAll(tempRoot, 0700); err != nil {
		return gitPushResult{}, err
	}
	workDir, err := os.MkdirTemp(tempRoot, "push-")
	if err != nil {
		return gitPushResult{}, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	remoteURL, auth, err := gitSyncAuth(ctx, settings, credential)
	if err != nil {
		return gitPushResult{}, err
	}
	endpoint, err := transport.NewEndpoint(remoteURL)
	if err != nil {
		return gitPushResult{}, err
	}
	if endpoint.Protocol == "https" {
		gitProtocolMu.Lock()
		oldProtocol := client.Protocols["https"]
		client.InstallProtocol("https", githttp.NewClient(&http.Client{
			Transport:     &http.Transport{Proxy: nil, DialContext: publicGitDialContext},
			Timeout:       90 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		}))
		defer func() {
			client.InstallProtocol("https", oldProtocol)
			gitProtocolMu.Unlock()
		}()
	}
	branch := plumbing.NewBranchReferenceName(settings.Branch)
	emptyRemote := false
	repo, err := git.PlainCloneContext(ctx, workDir, false, &git.CloneOptions{
		URL: remoteURL, Auth: auth,
	})
	if err != nil {
		if !errors.Is(err, transport.ErrEmptyRemoteRepository) {
			return gitPushResult{}, err
		}
		if removeErr := os.RemoveAll(workDir); removeErr != nil {
			return gitPushResult{}, removeErr
		}
		if err = os.Mkdir(workDir, 0700); err != nil {
			return gitPushResult{}, err
		}
		repo, err = git.PlainInit(workDir, false)
		if err != nil {
			return gitPushResult{}, err
		}
		if _, err = repo.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{remoteURL}}); err != nil {
			return gitPushResult{}, err
		}
		emptyRemote = true
	}
	worktree, err := repo.Worktree()
	if err != nil {
		return gitPushResult{}, err
	}
	if emptyRemote {
		err = repo.Storer.SetReference(plumbing.NewSymbolicReference(plumbing.HEAD, branch))
	} else if _, branchErr := repo.Reference(branch, true); branchErr == nil {
		err = worktree.Checkout(&git.CheckoutOptions{Branch: branch})
	} else if remoteBranch, remoteErr := repo.Reference(plumbing.NewRemoteReferenceName("origin", settings.Branch), true); remoteErr == nil {
		err = worktree.Checkout(&git.CheckoutOptions{Branch: branch, Hash: remoteBranch.Hash(), Create: true})
	} else {
		var currentHead *plumbing.Reference
		currentHead, err = repo.Head()
		if err == nil {
			err = worktree.Checkout(&git.CheckoutOptions{Branch: branch, Hash: currentHead.Hash(), Create: true})
		}
	}
	if err != nil {
		return gitPushResult{}, err
	}
	activePaths := make(map[string]struct{}, len(files))
	for _, file := range files {
		if filepath.Base(file.Path) != file.Path || !strings.HasSuffix(file.Path, ".zone") {
			return gitPushResult{}, errors.New("unsafe zone export path")
		}
		activePaths[file.Path] = struct{}{}
		fullPath := filepath.Join(workDir, file.Path)
		if info, statErr := os.Lstat(fullPath); statErr == nil {
			if info.IsDir() {
				return gitPushResult{}, errors.New("zone export path is occupied by a directory")
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if err = os.Remove(fullPath); err != nil {
					return gitPushResult{}, err
				}
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return gitPushResult{}, statErr
		}
		if err = os.WriteFile(fullPath, []byte(file.Content), 0600); err != nil {
			return gitPushResult{}, err
		}
		if _, err = worktree.Add(file.Path); err != nil {
			return gitPushResult{}, err
		}
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return gitPushResult{}, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".zone") || !gitZoneFilenamePattern.MatchString(strings.TrimSuffix(name, ".zone")) {
			continue
		}
		if _, keep := activePaths[name]; keep {
			continue
		}
		if _, err = worktree.Remove(name); err != nil {
			return gitPushResult{}, err
		}
	}
	status, err := worktree.Status()
	if err != nil {
		return gitPushResult{}, err
	}
	if status.IsClean() {
		head, headErr := repo.Head()
		if headErr != nil {
			return gitPushResult{}, headErr
		}
		return gitPushResult{Revision: head.Hash().String(), ZoneCount: len(files), Status: "unchanged"}, nil
	}
	commit, err := worktree.Commit("Sync DNS zones", &git.CommitOptions{Author: &object.Signature{
		Name: "redxt", Email: "redxt@localhost", When: at.UTC(),
	}})
	if err != nil {
		return gitPushResult{}, err
	}
	if err = repo.PushContext(ctx, &git.PushOptions{
		RemoteName: "origin", Auth: auth,
		RefSpecs: []gitconfig.RefSpec{gitconfig.RefSpec(fmt.Sprintf("%s:%s", branch.String(), branch.String()))},
	}); err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return gitPushResult{}, err
	}
	return gitPushResult{Revision: commit.String(), ZoneCount: len(files), PushedAt: at.UTC(), Status: "pushed"}, nil
}

func gitSyncAuth(ctx context.Context, settings store.OrgGitSync, credential string) (string, transport.AuthMethod, error) {
	if settings.AuthType == "token" {
		return settings.RemoteURL, &githttp.BasicAuth{Username: settings.CredentialUsername, Password: credential}, nil
	}
	remote, err := url.Parse(settings.RemoteURL)
	if err != nil {
		return "", nil, errors.New("SSH remote is invalid")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, remote.Hostname())
	if err != nil || len(addresses) == 0 {
		return "", nil, errors.New("SSH remote host could not be resolved")
	}
	for _, address := range addresses {
		if !publicGitIP(address.IP) {
			return "", nil, errors.New("SSH remote host resolves to a non-public address")
		}
	}
	username := "git"
	if remote.User != nil && remote.User.Username() != "" {
		username = remote.User.Username()
	}
	knownHosts, err := gitssh.NewKnownHostsCallback()
	if err != nil {
		return "", nil, errors.New("SSH host keys are unavailable")
	}
	originalAddress := remote.Hostname()
	port := remote.Port()
	if port == "" {
		port = "22"
	} else {
		originalAddress = "[" + originalAddress + "]:" + port
	}
	auth, err := gitssh.NewPublicKeys(username, []byte(credential), "")
	if err != nil {
		return "", nil, errors.New("SSH credential is not a supported private key")
	}
	auth.HostKeyCallback = func(_ string, remoteAddr net.Addr, key ssh.PublicKey) error {
		return knownHosts(originalAddress, remoteAddr, key)
	}
	remote.Host = net.JoinHostPort(addresses[0].IP.String(), port)
	return remote.String(), auth, nil
}

func publicGitDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("remote host could not be resolved")
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	for _, candidate := range addresses {
		if !publicGitIP(candidate.IP) {
			return nil, errors.New("remote host resolves to a non-public address")
		}
	}
	var lastErr error
	for _, candidate := range addresses {
		connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
		if dialErr == nil {
			return connection, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

type gitPushResult struct {
	Revision  string
	ZoneCount int
	PushedAt  time.Time
	Status    string
}
