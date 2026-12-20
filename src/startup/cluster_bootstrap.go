package startup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func (s *Server) nodeIdentityID(ctx context.Context) (string, error) {
	if s.Config == nil {
		return database.NodeID(ctx, s.ServerDB)
	}
	if id := strings.TrimSpace(s.Config.Server.Cluster.NodeID); id != "" {
		return id, nil
	}
	if s.ServerDB != nil && s.ServerDB.Driver() == database.DriverPostgres {
		legacyID, err := database.NodeID(ctx, s.ServerDB)
		if err != nil {
			return "", err
		}
		registered, err := database.ClusterNodeIDExists(ctx, s.ServerDB, legacyID)
		if err != nil {
			return "", err
		}
		if registered {
			return s.persistNodeIdentityID(legacyID)
		}
	}
	hostname, _ := os.Hostname()
	id, err := config.DefaultClusterNodeID(hostname)
	if err != nil {
		return "", fmt.Errorf("startup: generate node identity: %w", err)
	}
	return s.persistNodeIdentityID(id)
}

func (s *Server) persistNodeIdentityID(id string) (string, error) {
	previous := s.Config.Server.Cluster.NodeID
	s.Config.Server.Cluster.NodeID = id
	if err := s.Config.Save(); err != nil {
		s.Config.Server.Cluster.NodeID = previous
		return "", fmt.Errorf("startup: persist node identity: %w", err)
	}
	return id, nil
}

func (s *Server) buildClusterBootstrap(ctx context.Context, token, hostname, tokenID string) (security.ClusterBootstrapPayload, error) {
	if s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres {
		return security.ClusterBootstrapPayload{}, errors.New("startup: cluster bootstrap requires a shared PostgreSQL database")
	}
	identity, err := database.ReadClusterIdentity(ctx, s.ServerDB)
	if err != nil {
		return security.ClusterBootstrapPayload{}, err
	}
	cipher, err := clusterSecretCipher(s.Config)
	if err != nil {
		return security.ClusterBootstrapPayload{}, err
	}
	secretSnapshot, err := database.ReadClusterSecrets(ctx, s.ServerDB)
	if err != nil {
		return security.ClusterBootstrapPayload{}, err
	}
	secrets := make(map[string]string, len(secretSnapshot.Entries))
	for _, entry := range secretSnapshot.Entries {
		value, err := decryptClusterSecret(cipher, entry.ValueEnc)
		if err != nil {
			return security.ClusterBootstrapPayload{}, fmt.Errorf("startup: decrypt shared bootstrap secret %s: %w", entry.Key, err)
		}
		secrets[entry.Key] = value
	}
	pgpPair, err := database.ReadPGPSecretPair(ctx, s.ServerDB)
	if err != nil {
		return security.ClusterBootstrapPayload{}, err
	}
	if pgpPair.Found {
		public, privateEncrypted, found, err := decryptClusterPGP(s.Config, pgpPair)
		if err != nil {
			return security.ClusterBootstrapPayload{}, err
		}
		if found {
			secrets[database.PGPPublicSecretName] = public
			secrets[database.PGPPrivateSecretName] = privateEncrypted
		}
	}
	if version := s.Config.Server.Security.EncryptionKeyVersion; version > 0 {
		secrets["server.security.encryption_key_version"] = strconv.Itoa(version)
	}
	dbConfig := s.Config.Server.Database
	cacheConfig := s.Config.Server.Cache
	input := security.ClusterBootstrapInput{
		ClusterID: identity.ID, ClusterName: identity.Name, EncryptionKey: s.Config.Server.Security.EncryptionKey,
		TokenID: tokenID,
		Database: security.ClusterBootstrapDatabase{
			Driver: dbConfig.Type, URL: dbConfig.URL, Host: dbConfig.Host, Port: dbConfig.Port,
			Name: dbConfig.Name, Username: dbConfig.User, Password: dbConfig.Password,
			SSLMode: dbConfig.SSLMode, SSLCA: dbConfig.SSLCA, SSLCert: dbConfig.SSLCert, SSLKey: dbConfig.SSLKey,
		},
		Cache: security.ClusterBootstrapCache{
			Type: cacheConfig.Type, URL: cacheConfig.URL, Host: cacheConfig.Host, Port: cacheConfig.Port,
			DB: cacheConfig.DB, Username: cacheConfig.Username, Password: cacheConfig.Password,
			TLS: cacheConfig.TLS, TLSSkipVerify: cacheConfig.TLSSkipVerify,
			TLSCA: cacheConfig.TLSCA, TLSCert: cacheConfig.TLSCert, TLSKey: cacheConfig.TLSKey,
		},
		Secrets: secrets, TLSFiles: make(map[string]string),
	}
	for _, name := range []string{dbConfig.SSLCA, dbConfig.SSLCert, dbConfig.SSLKey, cacheConfig.TLSCA, cacheConfig.TLSCert, cacheConfig.TLSKey} {
		if name == "" {
			continue
		}
		if _, exists := input.TLSFiles[name]; exists {
			continue
		}
		content, err := readClusterTLSFile(s.Paths.SSL, name)
		if err != nil {
			return security.ClusterBootstrapPayload{}, err
		}
		input.TLSFiles[name] = string(content)
	}
	return security.EncryptClusterBootstrap(token, hostname, input)
}

func (s *Server) initializeClusterSharedSecrets(ctx context.Context, nodeID string) error {
	values, err := s.Config.ClusterSecretValues()
	if err != nil {
		return fmt.Errorf("startup: collect cluster secrets: %w", err)
	}
	cipher, err := clusterSecretCipher(s.Config)
	if err != nil {
		return err
	}
	encrypted := make(map[string]string, len(values))
	for key, value := range values {
		sealed, err := cipher.EncryptString(value)
		if err != nil {
			return fmt.Errorf("startup: encrypt initial cluster secret %s: %w", key, err)
		}
		encrypted[key] = "enc:" + sealed
	}
	if _, err := database.InitializeClusterSecrets(ctx, s.ServerDB, encrypted, "node:"+nodeID); err != nil {
		return fmt.Errorf("startup: initialize shared cluster secrets: %w", err)
	}
	return s.syncClusterSecretSnapshot(ctx)
}

func readClusterTLSFile(root, name string) ([]byte, error) {
	if root == "" || name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return nil, fmt.Errorf("startup: invalid cluster TLS filename")
	}
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("startup: read cluster TLS file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("startup: cluster TLS path is not a regular file")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("startup: read cluster TLS file: %w", err)
	}
	return content, nil
}
