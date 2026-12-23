package startup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/retry"
	"github.com/webappsgo/redxt/src/server/admin"
)

const clusterBootAssetSyncInterval = 30 * time.Second

type clusterBootAssetState struct {
	storageKey string
	size       int64
	digest     string
	modified   int64
}

type clusterBootAssetPeer struct {
	client *http.Client
	origin *url.URL
}

func (s *Server) syncClusterBootAssets(ctx context.Context) error {
	if s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres {
		return nil
	}
	s.clusterBootAssetSyncMu.Lock()
	defer s.clusterBootAssetSyncMu.Unlock()

	store := admin.NewStoreWithSessionDB(s.UsersDB, s.ServerDB)
	nodes, err := database.ListNodes(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	peers := make([]clusterBootAssetPeer, 0, len(nodes))
	now := time.Now().UTC()
	for _, node := range nodes {
		if node.ID == s.clusterNodeID || node.EffectiveState(now) == database.NodeOffline ||
			node.EffectiveState(now) == database.NodeRemoved || node.EffectiveState(now) == database.NodeStale || node.PublicURL == "" {
			continue
		}
		client, origin, err := admin.ClusterPeerHTTPClient(ctx, node.PublicURL)
		if err != nil {
			continue
		}
		peers = append(peers, clusterBootAssetPeer{client: client, origin: origin})
	}
	defer func() {
		for _, peer := range peers {
			peer.client.CloseIdleConnections()
		}
	}()

	var syncErrors []error
	for offset := 0; ; offset += 200 {
		assets, err := store.ListBootAssets(ctx, 200, offset)
		if err != nil {
			return errors.Join(append(syncErrors, err)...)
		}
		if len(assets) == 0 {
			break
		}
		for _, asset := range assets {
			if asset.State != "published" || asset.VerificationStatus != "verified" {
				continue
			}
			valid, err := s.clusterBootAssetExists(asset)
			if err != nil {
				syncErrors = append(syncErrors, fmt.Errorf("inspect boot asset %d: %w", asset.ID, err))
				continue
			}
			if valid {
				continue
			}
			if asset.ID < 1 || asset.SizeBytes < 1 || !validClusterBootAssetKey(asset.StorageKey) || !validBootAssetDigest(asset.SHA256) {
				syncErrors = append(syncErrors, fmt.Errorf("boot asset %d metadata is invalid", asset.ID))
				continue
			}
			usage, usageErr := disk.Usage(s.Paths.Data)
			if usageErr != nil || usage == nil || usage.Free <= usage.Free/10 || uint64(asset.SizeBytes) > usage.Free-usage.Free/10 {
				syncErrors = append(syncErrors, fmt.Errorf("boot asset %d does not fit within the reserved local disk space", asset.ID))
				continue
			}
			synced := false
			for _, peer := range peers {
				requestURL, err := clusterBootAssetURL(peer.origin, s.Config, asset.ID)
				if err != nil {
					syncErrors = append(syncErrors, err)
					continue
				}
				if err := fetchClusterBootAsset(ctx, peer.client, requestURL, s.Config.Server.Token, asset, s.Paths.Data); err != nil {
					continue
				}
				synced = true
				break
			}
			if !synced {
				syncErrors = append(syncErrors, fmt.Errorf("boot asset %d is not available from an active cluster peer", asset.ID))
				continue
			}
			valid, err = s.clusterBootAssetExists(asset)
			if err != nil || !valid {
				syncErrors = append(syncErrors, fmt.Errorf("boot asset %d failed local verification after transfer", asset.ID))
			}
		}
		if len(assets) < 200 {
			break
		}
	}
	return errors.Join(syncErrors...)
}

func clusterBootAssetURL(origin *url.URL, cfg interface {
	APIBasePath() string
	AdminBasePath() string
}, assetID int64) (string, error) {
	if origin == nil || assetID < 1 {
		return "", errors.New("startup: invalid cluster boot asset peer")
	}
	base := cfg.APIBasePath() + "/server/" + strings.TrimPrefix(cfg.AdminBasePath(), "/server/")
	return url.JoinPath(origin.String(), base, "boot-assets", strconv.FormatInt(assetID, 10), "content")
}

func (s *Server) clusterBootAssetExists(asset admin.BootAsset) (bool, error) {
	file, err := openClusterBootAsset(s.Paths.Data, asset.StorageKey)
	if errors.Is(err, os.ErrNotExist) {
		delete(s.clusterBootAssetsSeen, asset.ID)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	state := clusterBootAssetState{storageKey: asset.StorageKey, size: asset.SizeBytes, digest: strings.ToLower(asset.SHA256), modified: info.ModTime().UnixNano()}
	if info.Size() != asset.SizeBytes || !info.Mode().IsRegular() {
		delete(s.clusterBootAssetsSeen, asset.ID)
		return false, nil
	}
	if seen, ok := s.clusterBootAssetsSeen[asset.ID]; ok && seen == state {
		return true, nil
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != state.digest {
		delete(s.clusterBootAssetsSeen, asset.ID)
		return false, nil
	}
	if s.clusterBootAssetsSeen == nil {
		s.clusterBootAssetsSeen = make(map[int64]clusterBootAssetState)
	}
	s.clusterBootAssetsSeen[asset.ID] = state
	return true, nil
}

func fetchClusterBootAsset(ctx context.Context, client *http.Client, requestURL, token string, asset admin.BootAsset, dataDir string) error {
	if client == nil || token == "" || asset.ID < 1 || asset.SizeBytes < 1 || asset.SizeBytes == math.MaxInt64 || !validClusterBootAssetKey(asset.StorageKey) || !validBootAssetDigest(asset.SHA256) {
		return errors.New("startup: invalid cluster boot asset transfer request")
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "boot", "assets"), 0o700); err != nil {
		return err
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = dataRoot.Close() }()
	root, err := dataRoot.OpenRoot(filepath.Join("boot", "assets"))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll("objects", 0o700); err != nil {
		return err
	}
	err = retry.DoHTTPRead(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if requestErr != nil {
			return nil, requestErr
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/octet-stream")
		return request, nil
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK || response.Header.Get("X-Content-SHA256") != asset.SHA256 ||
			response.Header.Get("X-Content-Length") != strconv.FormatInt(asset.SizeBytes, 10) ||
			response.ContentLength != asset.SizeBytes {
			return errors.New("startup: cluster peer returned an invalid boot asset response")
		}
		tokenBytes := make([]byte, 16)
		if _, err := rand.Read(tokenBytes); err != nil {
			return err
		}
		temporary := ".cluster-sync-" + hex.EncodeToString(tokenBytes)
		file, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		removeTemporary := true
		defer func() {
			_ = file.Close()
			if removeTemporary {
				_ = root.Remove(temporary)
			}
		}()
		hash := sha256.New()
		written, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, asset.SizeBytes+1))
		if err != nil {
			return fmt.Errorf("startup: read cluster boot asset: %w", err)
		}
		if written != asset.SizeBytes || hex.EncodeToString(hash.Sum(nil)) != strings.ToLower(asset.SHA256) {
			return errors.New("startup: cluster boot asset content failed size or checksum verification")
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		if err := root.Rename(temporary, asset.StorageKey); err != nil {
			return err
		}
		removeTemporary = false
		return nil
	})
	return err
}

func openClusterBootAsset(dataDir, storageKey string) (*os.File, error) {
	if dataDir == "" || !validClusterBootAssetKey(storageKey) {
		return nil, errors.New("startup: invalid cluster boot asset key")
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dataRoot.Close() }()
	root, err := dataRoot.OpenRoot(filepath.Join("boot", "assets"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Open(storageKey)
}

func validClusterBootAssetKey(value string) bool {
	if len(value) != len("objects/")+32 || !strings.HasPrefix(value, "objects/") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "objects/"))
	return err == nil
}

func validBootAssetDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
