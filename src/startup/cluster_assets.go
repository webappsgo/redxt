package startup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

const clusterAssetPrefix = "assets."

func encodeClusterAsset(data []byte) (string, error) {
	encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(data))
	return string(encoded), err
}

func decodeClusterAsset(value string) ([]byte, bool, error) {
	if value == "null" {
		return nil, true, nil
	}
	var encoded string
	if err := json.Unmarshal([]byte(value), &encoded); err != nil {
		return nil, false, fmt.Errorf("invalid mirrored asset value: %w", err)
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(data) == 0 || len(data) > 256<<10 {
		return nil, false, errors.New("invalid mirrored asset content")
	}
	return data, false, nil
}

func (s *Server) applyClusterAssets(snapshot database.ClusterConfigSnapshot) error {
	baseline := make(map[string]string)
	for _, entry := range snapshot.Entries {
		name, ok := strings.CutPrefix(entry.Key, clusterAssetPrefix)
		if !ok {
			continue
		}
		data, tombstone, err := decodeClusterAsset(entry.Value)
		if err != nil {
			return fmt.Errorf("startup: decode cluster asset %q: %w", name, err)
		}
		path := filepath.Join(s.Paths.Data, "assets", name)
		info, statErr := os.Lstat(path)
		if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			if tombstone {
				return fmt.Errorf("startup: cluster tombstone cannot remove operator-managed asset symlink %q", name)
			}
			current, readErr := os.ReadFile(path)
			if readErr != nil || !bytes.Equal(current, data) {
				return fmt.Errorf("startup: cluster asset differs from operator-managed symlink %q", name)
			}
		} else if statErr != nil && !os.IsNotExist(statErr) {
			return fmt.Errorf("startup: inspect cluster asset %q: %w", name, statErr)
		} else if tombstone {
			err = config.RemoveBrandingAsset(s.Paths.Data, name)
		} else {
			err = config.WriteBrandingAsset(s.Paths.Data, name, data)
		}
		if err != nil {
			return fmt.Errorf("startup: apply cluster asset %q: %w", name, err)
		}
		baseline[name] = entry.Value
	}
	s.clusterAssetMu.Lock()
	s.clusterAssetBaseline = baseline
	s.clusterAssetMu.Unlock()
	return nil
}

func (s *Server) seedClusterAssets(ctx context.Context, snapshot database.ClusterConfigSnapshot, nodeID string) error {
	files, err := readLocalClusterAssets(s.Paths.Data)
	if err != nil {
		return err
	}
	rows := clusterAssetEntries(snapshot)
	for name, data := range files {
		if _, exists := rows[name]; exists {
			continue
		}
		value, err := encodeClusterAsset(data)
		if err != nil {
			return err
		}
		if _, err := database.WriteClusterConfig(ctx, s.ServerDB, clusterAssetPrefix+name, value, "node:"+nodeID, 0); err != nil {
			return fmt.Errorf("startup: seed cluster asset %q: %w", name, err)
		}
	}
	return nil
}

func (s *Server) syncLocalClusterAssets(ctx context.Context, snapshot database.ClusterConfigSnapshot, nodeID string) error {
	files, err := readLocalClusterAssets(s.Paths.Data)
	if err != nil {
		return err
	}
	rows := clusterAssetEntries(snapshot)
	baseline := make(map[string]string)
	s.clusterAssetMu.Lock()
	for name, value := range s.clusterAssetBaseline {
		baseline[name] = value
	}
	s.clusterAssetMu.Unlock()

	names := make(map[string]struct{}, len(rows)+len(files))
	for name := range rows {
		names[name] = struct{}{}
	}
	for name := range files {
		names[name] = struct{}{}
	}
	for name := range names {
		row, exists := rows[name]
		if !exists {
			if _, changedLocally := files[name]; !changedLocally {
				continue
			}
		}
		observed := "null"
		if exists {
			observed = row.Value
		}
		if baselineValue, known := baseline[name]; known && baselineValue != observed {
			continue
		}
		data, existsLocally := files[name]
		value := "null"
		if existsLocally {
			value, err = encodeClusterAsset(data)
			if err != nil {
				return err
			}
		}
		if value == observed {
			continue
		}
		revision := int64(0)
		if exists {
			revision = row.Revision
		}
		if _, err := database.WriteClusterConfig(ctx, s.ServerDB, clusterAssetPrefix+name, value, "node:"+nodeID, revision); err != nil {
			return fmt.Errorf("startup: sync local cluster asset %q: %w", name, err)
		}
	}
	return nil
}

func clusterAssetEntries(snapshot database.ClusterConfigSnapshot) map[string]database.ClusterConfigEntry {
	entries := make(map[string]database.ClusterConfigEntry)
	for _, entry := range snapshot.Entries {
		if name, ok := strings.CutPrefix(entry.Key, clusterAssetPrefix); ok {
			entries[name] = entry
		}
	}
	return entries
}

func readLocalClusterAssets(dataDir string) (map[string][]byte, error) {
	assetsDir := filepath.Join(dataDir, "assets")
	info, err := os.Stat(assetsDir)
	if os.IsNotExist(err) {
		return map[string][]byte{}, nil
	}
	if err != nil || !info.IsDir() {
		return nil, errors.New("startup: branding assets path is not a regular directory")
	}
	entries, err := os.ReadDir(assetsDir)
	if err != nil {
		return nil, fmt.Errorf("startup: read branding assets: %w", err)
	}
	files := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".branding-sync-") {
			continue
		}
		path := filepath.Join(assetsDir, name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("startup: branding asset %q is not a regular file", name)
		}
		if info.Size() > 256<<10 {
			return nil, fmt.Errorf("startup: branding asset %q exceeds 256 KiB", name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("startup: read branding asset %q: %w", name, err)
		}
		if config.ValidateBrandingAsset(name, data) != nil {
			return nil, fmt.Errorf("startup: invalid branding asset %q", name)
		}
		files[name] = data
	}
	return files, nil
}
