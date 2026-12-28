package overlay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cretz/bine/torutil"
	"github.com/cretz/bine/torutil/ed25519"
)

const (
	torVanityMaxPrefix = 6
	torVanityDirName   = "vanity"
)

var (
	torSecretKeyHeader = []byte("== ed25519v1-secret: type0 ==")
	torPublicKeyHeader = []byte("== ed25519v1-public: type0 ==")
)

// TorVanityStatus is a public, secret-free snapshot of the built-in key search.
type TorVanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           uint64   `json:"rate,omitempty"`
	ElapsedSeconds int64    `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates"`
}

type torVanitySearch struct {
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	prefix     string
	workers    int
	startedAt  time.Time
	attempts   atomic.Uint64
	state      string
	candidates []string
}

// StartVanity starts a single background v3 onion key search.
func (tm *TorManager) StartVanity(prefix string, workers int) error {
	if len(prefix) < 1 || len(prefix) > torVanityMaxPrefix {
		return fmt.Errorf("prefix must be 1 to %d characters", torVanityMaxPrefix)
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return errors.New("prefix must use lowercase base32 characters a-z and 2-7")
		}
	}
	maxWorkers := runtime.NumCPU()
	if workers == 0 {
		workers = maxWorkers - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maxWorkers {
		return fmt.Errorf("workers must be between 1 and %d", maxWorkers)
	}
	if tm == nil || tm.paths.Data == "" {
		return errors.New("tor data directory is unavailable")
	}
	tm.vanityMu.Lock()
	if tm.vanity != nil {
		tm.vanity.mu.Lock()
		running := tm.vanity.state == "running"
		runningPrefix := tm.vanity.prefix
		tm.vanity.mu.Unlock()
		if running {
			tm.vanityMu.Unlock()
			return fmt.Errorf("a vanity search for prefix %q is already running", runningPrefix)
		}
	}
	ctx, cancel := context.WithCancel(tm.ctx)
	search := &torVanitySearch{ctx: ctx, cancel: cancel, prefix: prefix, workers: workers, startedAt: time.Now(), state: "running"}
	tm.vanity = search
	tm.vanityMu.Unlock()
	go tm.runVanitySearch(search)
	return nil
}

func (tm *TorManager) runVanitySearch(search *torVanitySearch) {
	var workers sync.WaitGroup
	for range search.workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for search.ctx.Err() == nil {
				key, err := ed25519.GenerateKey(nil)
				if err != nil {
					continue
				}
				address := torutil.OnionServiceIDFromV3PublicKey(key.PublicKey()) + ".onion"
				search.attempts.Add(1)
				if strings.HasPrefix(address, search.prefix) {
					if err := tm.saveVanityCandidate(address, key); err != nil {
						continue
					}
					search.mu.Lock()
					if search.state == "running" {
						search.state = "found"
						search.candidates = append(search.candidates, address)
						search.cancel()
					}
					search.mu.Unlock()
					return
				}
			}
		}()
	}
	workers.Wait()
	search.mu.Lock()
	if search.state == "running" {
		search.state = "idle"
	}
	search.mu.Unlock()
}

func (tm *TorManager) saveVanityCandidate(address string, key ed25519.KeyPair) error {
	root := filepath.Join(tm.paths.Data, "tor", torVanityDirName)
	if err := ensureDir(root); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(root, ".candidate-")
	if err != nil {
		return err
	}
	if err := os.Chmod(staging, 0o700); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(staging)
		}
	}()
	secret := torKeyFile(torSecretKeyHeader, key.PrivateKey())
	public := torKeyFile(torPublicKeyHeader, key.PublicKey())
	for name, contents := range map[string][]byte{
		"hs_ed25519_secret_key": secret,
		"hs_ed25519_public_key": public,
		"hostname":              []byte(address + "\n"),
	} {
		if err := writeSecureFile(filepath.Join(staging, name), contents); err != nil {
			return err
		}
	}
	destination := filepath.Join(root, address)
	if _, err := os.Stat(destination); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(staging, destination); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func torKeyFile(header, key []byte) []byte {
	data := make([]byte, 32+len(key))
	copy(data, header)
	copy(data[32:], key)
	return data
}

// ValidateTorKeyFiles validates an imported key set and returns its v3 hostname.
func ValidateTorKeyFiles(secret, public, hostname []byte) (string, error) {
	if len(secret) != 96 || string(secret[:29]) != string(torSecretKeyHeader) || secret[29] != 0 || secret[30] != 0 || secret[31] != 0 {
		return "", errors.New("invalid Tor v3 secret key file")
	}
	if secret[32]&7 != 0 || secret[63]&0x80 != 0 || secret[63]&0x40 == 0 {
		return "", errors.New("invalid Tor v3 expanded secret key")
	}
	key := ed25519.PrivateKey(secret[32:]).KeyPair()
	address := torutil.OnionServiceIDFromV3PublicKey(key.PublicKey()) + ".onion"
	wantPublic := torKeyFile(torPublicKeyHeader, key.PublicKey())
	if len(public) > 0 && !bytes.Equal(public, wantPublic) {
		return "", errors.New("public key does not match the secret key")
	}
	if len(hostname) > 0 && strings.TrimSpace(string(hostname)) != address {
		return "", errors.New("hostname does not match the secret key")
	}
	return address, nil
}

// VanityStatus returns current search progress and candidates already stored on disk.
func (tm *TorManager) VanityStatus() TorVanityStatus {
	status := TorVanityStatus{State: "idle", Candidates: []string{}}
	if tm == nil {
		return status
	}
	tm.vanityMu.Lock()
	search := tm.vanity
	tm.vanityMu.Unlock()
	if search != nil {
		search.mu.Lock()
		status.State = search.state
		status.Prefix = search.prefix
		status.Workers = search.workers
		status.Attempts = search.attempts.Load()
		elapsed := time.Since(search.startedAt)
		status.ElapsedSeconds = int64(elapsed.Seconds())
		if elapsed > 0 {
			status.Rate = uint64(float64(status.Attempts) / elapsed.Seconds())
		}
		status.Candidates = append(status.Candidates, search.candidates...)
		search.mu.Unlock()
	}
	if tm.paths.Data != "" {
		root := filepath.Join(tm.paths.Data, "tor", torVanityDirName)
		entries, err := os.ReadDir(root)
		if err == nil {
			for _, entry := range entries {
				if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
					continue
				}
				address := filepath.Join(root, entry.Name(), "hostname")
				contents, readErr := os.ReadFile(address)
				if readErr == nil {
					hostname := strings.TrimSpace(string(contents))
					if validTorHostname(hostname) {
						found := false
						for _, candidate := range status.Candidates {
							found = found || candidate == hostname
						}
						if !found {
							status.Candidates = append(status.Candidates, hostname)
						}
					}
				}
			}
		}
	}
	return status
}

// CancelVanity cancels the active search while keeping completed candidates.
func (tm *TorManager) CancelVanity() bool {
	if tm == nil {
		return false
	}
	tm.vanityMu.Lock()
	search := tm.vanity
	tm.vanityMu.Unlock()
	if search == nil {
		return false
	}
	search.mu.Lock()
	defer search.mu.Unlock()
	if search.state != "running" {
		return false
	}
	search.state = "idle"
	search.cancel()
	return true
}

// ApplyVanity activates a stored candidate through the standard Tor key swap.
func (tm *TorManager) ApplyVanity(address string) (string, error) {
	if tm == nil || !validTorHostname(address) {
		return "", errors.New("invalid vanity address")
	}
	root := filepath.Join(tm.paths.Data, "tor", torVanityDirName, address)
	return tm.applyTorCandidate(address, root)
}

func (tm *TorManager) applyTorCandidate(address, root string) (string, error) {
	secret, err := os.ReadFile(filepath.Join(root, "hs_ed25519_secret_key"))
	if err != nil {
		return "", err
	}
	public, err := os.ReadFile(filepath.Join(root, "hs_ed25519_public_key"))
	if err != nil {
		return "", err
	}
	hostname, err := os.ReadFile(filepath.Join(root, "hostname"))
	if err != nil {
		return "", err
	}
	if _, err := ValidateTorKeyFiles(secret, public, hostname); err != nil {
		return "", err
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.service != nil {
		if err := tm.service.Close(); err != nil {
			return "", fmt.Errorf("stop Tor before applying vanity candidate: %w", err)
		}
		tm.service = nil
	}
	siteDir := filepath.Join(tm.paths.Data, "tor", "site")
	if err := os.RemoveAll(siteDir); err != nil {
		return "", fmt.Errorf("remove existing Tor keys: %w", err)
	}
	if err := ensureDir(siteDir); err != nil {
		return "", err
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		if err := os.Rename(filepath.Join(root, name), filepath.Join(siteDir, name)); err != nil {
			return "", fmt.Errorf("move vanity key file %s: %w", name, err)
		}
	}
	if err := tm.startLocked(); err != nil {
		return "", err
	}
	if tm.service == nil || tm.service.OnionAddress() != address {
		return "", fmt.Errorf("tor did not publish vanity hostname %s", address)
	}
	if err := os.RemoveAll(root); err != nil {
		return "", fmt.Errorf("remove applied vanity candidate: %w", err)
	}
	return address, nil
}

func validTorHostname(hostname string) bool {
	if hostname != strings.ToLower(hostname) || !strings.HasSuffix(hostname, ".onion") || len(hostname) != 62 {
		return false
	}
	_, err := torutil.PublicKeyFromV3OnionServiceID(strings.TrimSuffix(hostname, ".onion"))
	return err == nil
}
