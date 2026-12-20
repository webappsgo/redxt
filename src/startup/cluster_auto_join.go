package startup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
)

const clusterJoinFirstRetry = 5 * time.Second
const clusterJoinMaximumRetry = 5 * time.Minute

func (s *Server) startAutomatedClusterJoin(parent context.Context) {
	if s.Config == nil || s.Config.ClusterAPIServer() == "" || s.Config.ClusterAPIKey() == "" {
		return
	}
	if s.ServerDB != nil && s.ServerDB.Driver() == database.DriverPostgres {
		if nodeID, err := s.nodeIdentityID(parent); err == nil {
			if joined, err := database.ClusterNodeIDExists(parent, s.ServerDB, nodeID); err == nil && joined {
				return
			}
		}
	}
	ctx, cancel := context.WithCancel(parent)
	s.clusterJoinCancel = cancel
	s.clusterJoinWG.Add(1)
	go s.runAutomatedClusterJoin(ctx)
}

func (s *Server) runAutomatedClusterJoin(ctx context.Context) {
	defer s.clusterJoinWG.Done()
	client := clusterJoinHTTPClient()
	defer func() {
		if transport, ok := client.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}()
	target, key := s.Config.ClusterAPIServer(), s.Config.ClusterAPIKey()
	delay := clusterJoinFirstRetry
	warnAt := time.Time{}
	for {
		attemptAt := time.Now().UTC()
		s.maintenanceMu.Lock()
		if s.clusterJoinSince.IsZero() {
			s.clusterJoinSince = attemptAt
		}
		s.clusterJoinAttempt = attemptAt
		s.clusterJoinAttempts++
		next := attemptAt.Add(delay)
		s.clusterJoinNextAttempt = &next
		s.maintenanceMu.Unlock()

		identity, self, err := resolveClusterPrimary(ctx, client, target, s.Config.APIBasePath(), key, s.clusterInstanceID)
		if err == nil {
			if self {
				if persistErr := s.persistSelfTargetClusterAPIKey(ctx, key); persistErr != nil {
					err = fmt.Errorf("could not initialize local cluster key: %w", persistErr)
				} else {
					s.setClusterJoinMaintenance(false)
					return
				}
			} else if identity.Role == "primary" {
				input, joinErr := requestClusterBootstrap(ctx, client, identity.JoinURL, key, version.Version(), clusterJoinHostname())
				if joinErr == nil {
					joinErr = s.applyAutomatedClusterBootstrap(ctx, input)
				}
				if joinErr == nil {
					s.Log.Infof("Automated cluster enrollment completed; restarting to use shared cluster services")
					select {
					case s.restartRequested <- struct{}{}:
					default:
					}
					return
				}
				err = joinErr
			}
		}
		s.setClusterJoinMaintenance(true)
		if warnAt.IsZero() || time.Since(warnAt) >= 5*time.Minute {
			reason := "cluster primary is not ready"
			if err != nil {
				reason = err.Error()
			}
			s.Log.Warnf("Automated cluster join is waiting for %s: %s", target, reason)
			warnAt = time.Now()
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
		}
		if delay < clusterJoinMaximumRetry {
			delay *= 2
			if delay > clusterJoinMaximumRetry {
				delay = clusterJoinMaximumRetry
			}
		}
	}
}

func (s *Server) persistSelfTargetClusterAPIKey(ctx context.Context, key string) error {
	if s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres || key == "" {
		return nil
	}
	stored, err := database.HasClusterAPIKey(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	if !stored {
		if _, err := database.InitializeClusterAPIKey(ctx, s.ServerDB, key); err != nil {
			return err
		}
		s.Log.Warnf("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
	}
	return nil
}

func (s *Server) setClusterJoinMaintenance(enabled bool) {
	if enabled {
		s.clusterJoinMaintenance.Store(true)
		return
	}
	s.clusterJoinMaintenance.Store(false)
	s.maintenanceMu.Lock()
	s.clusterJoinNextAttempt = nil
	s.maintenanceMu.Unlock()
}

func (s *Server) applyAutomatedClusterBootstrap(ctx context.Context, input security.ClusterBootstrapInput) error {
	if input.ClusterID == "" || input.ClusterName == "" {
		return errors.New("cluster bootstrap identity was invalid")
	}
	pgpPublic, hasPGPPublic := input.Secrets[database.PGPPublicSecretName]
	pgpPrivate, hasPGPPrivate := input.Secrets[database.PGPPrivateSecretName]
	if hasPGPPublic != hasPGPPrivate {
		return errors.New("cluster bootstrap contained an incomplete PGP keypair")
	}
	delete(input.Secrets, database.PGPPublicSecretName)
	delete(input.Secrets, database.PGPPrivateSecretName)
	for name, content := range input.TLSFiles {
		if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) || len(content) > 1<<20 {
			return errors.New("cluster bootstrap contained an invalid TLS file")
		}
	}
	if len(input.TLSFiles) > 0 {
		if err := os.MkdirAll(s.Paths.SSL, 0700); err != nil {
			return fmt.Errorf("create cluster TLS directory: %w", err)
		}
		for name, content := range input.TLSFiles {
			path := filepath.Join(s.Paths.SSL, name)
			if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
				return errors.New("cluster TLS destination is a symlink")
			} else if err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("inspect cluster TLS destination: %w", err)
			}
			if err := writeClusterPrivateFile(path, []byte(content)); err != nil {
				return fmt.Errorf("write cluster TLS file %q: %w", name, err)
			}
		}
	}
	dbConfig := config.Database{Type: input.Database.Driver, URL: input.Database.URL, Host: input.Database.Host, Port: input.Database.Port, Name: input.Database.Name, User: input.Database.Username, Password: input.Database.Password, SSLMode: input.Database.SSLMode, SSLCA: input.Database.SSLCA, SSLCert: input.Database.SSLCert, SSLKey: input.Database.SSLKey}
	cacheConfig := config.Cache{Type: input.Cache.Type, URL: input.Cache.URL, Host: input.Cache.Host, Port: input.Cache.Port, DB: input.Cache.DB, Username: input.Cache.Username, Password: input.Cache.Password, TLS: input.Cache.TLS, TLSSkipVerify: input.Cache.TLSSkipVerify, TLSCA: input.Cache.TLSCA, TLSCert: input.Cache.TLSCert, TLSKey: input.Cache.TLSKey}
	for _, value := range []string{dbConfig.SSLCA, dbConfig.SSLCert, dbConfig.SSLKey, cacheConfig.TLSCA, cacheConfig.TLSCert, cacheConfig.TLSKey} {
		if value != "" {
			if _, exists := input.TLSFiles[value]; !exists {
				return errors.New("cluster bootstrap omitted a referenced TLS file")
			}
		}
	}
	hostname := clusterJoinHostname()
	nodeID, err := s.nodeIdentityID(ctx)
	if err != nil {
		return err
	}
	displayName := strings.TrimSpace(s.Config.Server.Cluster.DisplayName)
	if displayName == "" {
		displayName = hostname
	}
	publicURL := strings.TrimSpace(s.Config.Server.Cluster.PublicURL)
	if publicURL == "" && strings.TrimSpace(s.Config.Server.FQDN) != "" {
		publicURL = "https://" + strings.TrimSpace(s.Config.Server.FQDN)
	}
	if publicURL == "" {
		return errors.New("cluster join requires a valid Node Identity public_url")
	}
	validateCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := admin.ValidateClusterPublicURL(validateCtx, publicURL); err != nil {
		return errors.New("cluster join requires a validated Node Identity public_url")
	}
	remoteDB, err := database.OpenServer(dbConfig, s.Paths.DB)
	if err != nil {
		return fmt.Errorf("open shared cluster database: %w", err)
	}
	defer func() { _ = remoteDB.Close() }()
	if remoteDB.Driver() != database.DriverPostgres {
		return errors.New("automated cluster join requires a PostgreSQL database")
	}
	exists, err := database.ClusterNodeIDExists(ctx, remoteDB, nodeID)
	if err != nil {
		return err
	}
	if exists {
		return errors.New("cluster node ID already exists; change Node Identity id before joining")
	}
	snapshot, err := database.ReadClusterConfig(ctx, remoteDB)
	if err != nil {
		return err
	}
	if err := s.writeClusterConfigSnapshot(snapshot); err != nil {
		return fmt.Errorf("write shared cluster configuration: %w", err)
	}
	if err := s.applyClusterAssets(snapshot); err != nil {
		return err
	}
	if err := s.Config.ApplyClusterBootstrap(config.ClusterBootstrap{Database: dbConfig, Cache: cacheConfig, EncryptionKey: input.EncryptionKey, Secrets: input.Secrets}); err != nil {
		return err
	}
	if hasPGPPublic {
		if err := applyClusterPGPBootstrap(ctx, remoteDB, s.Paths.Config, pgpPublic, pgpPrivate); err != nil {
			return err
		}
	}
	node := database.Node{ID: nodeID, DisplayName: displayName, Hostname: hostname, PublicURL: publicURL, AppVersion: version.Version(), CommitHash: version.Commit(), JoinedAt: time.Now().UTC()}
	if input.TokenID != "" {
		if err := database.RegisterClusterJoinNode(ctx, remoteDB, input.TokenID, node); err != nil {
			return err
		}
	} else if err := database.RegisterAutomatedClusterNode(ctx, remoteDB, node); err != nil {
		return err
	}
	for key := range input.Secrets {
		s.Log.Security("config.secret_replaced", slog.String("key", key))
	}
	return nil
}

func clusterJoinHostname() string {
	hostname, _ := os.Hostname()
	return strings.ToLower(strings.TrimSpace(hostname))
}

func writeClusterPrivateFile(path string, content []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".cluster-*")
	if err != nil {
		return err
	}
	tempPath := temporary.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}
