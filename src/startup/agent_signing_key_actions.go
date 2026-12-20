package startup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"gopkg.in/yaml.v3"
)

func (s *Server) rotateAgentSigningKey(ctx context.Context, actor string) (kid, previousKID string, queued int, err error) {
	if s == nil || s.ServerDB == nil || s.Config == nil || actor == "" {
		return "", "", 0, errors.New("startup: agent signing-key rotation is unavailable")
	}
	s.configReloadMu.Lock()
	defer s.configReloadMu.Unlock()
	currentKey := s.Config.Server.Agents.SigningKey
	if currentKey == "" {
		return "", "", 0, errors.New("startup: current agent signing key is unavailable")
	}
	snapshot, err := database.ReadClusterSecrets(ctx, s.ServerDB)
	if err != nil {
		return "", "", 0, fmt.Errorf("startup: read agent signing-key revision: %w", err)
	}
	cipher, err := clusterSecretCipher(s.Config)
	if err != nil {
		return "", "", 0, err
	}
	var found bool
	for _, entry := range snapshot.Entries {
		if entry.Key != "server.agents.signing_key" {
			continue
		}
		encoded, decryptErr := decryptClusterSecret(cipher, entry.ValueEnc)
		if decryptErr != nil {
			return "", "", 0, fmt.Errorf("startup: decrypt current agent signing key: %w", decryptErr)
		}
		var storedKey string
		if decodeErr := yaml.Unmarshal([]byte(encoded), &storedKey); decodeErr != nil || storedKey == "" {
			return "", "", 0, errors.New("startup: shared agent signing key is invalid")
		}
		if storedKey != currentKey {
			return "", "", 0, database.ErrClusterSecretConflict
		}
		found = true
		break
	}
	if !found {
		return "", "", 0, errors.New("startup: shared agent signing key is missing")
	}
	previousPublic, previousKID, err := security.AgentSigningPublicKey(currentKey)
	if err != nil || len(previousPublic) != 32 {
		return "", "", 0, errors.New("startup: current agent signing key is invalid")
	}
	nextKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		return "", "", 0, fmt.Errorf("startup: generate next agent signing key: %w", err)
	}
	nextPublic, kid, err := security.AgentSigningPublicKey(nextKey)
	if err != nil || len(nextPublic) != 32 || kid == previousKID {
		return "", "", 0, errors.New("startup: generated agent signing key is invalid")
	}
	encoded, err := yaml.Marshal(nextKey)
	if err != nil {
		return "", "", 0, fmt.Errorf("startup: encode next agent signing key: %w", err)
	}
	sealed, err := cipher.EncryptString(string(encoded))
	if err != nil {
		return "", "", 0, fmt.Errorf("startup: encrypt next agent signing key: %w", err)
	}
	queued = 0
	version, err := database.UpdateClusterSecretsWithAgentInstructionFactoryAtVersion(ctx, s.ServerDB,
		map[string]string{"server.agents.signing_key": "enc:" + sealed}, "admin:"+actor, snapshot.Version,
		func(ctx context.Context, tx *sql.Tx) ([]database.AgentInstructionBatch, error) {
			batches, buildErr := admin.BuildAgentSigningKeyRolloverTx(ctx, tx, currentKey, nextKey)
			queued = len(batches)
			return batches, buildErr
		})
	if err != nil {
		return "", "", 0, fmt.Errorf("startup: commit agent signing-key rotation: %w", err)
	}
	s.Config.Server.Agents.SigningKey = nextKey
	if err := s.Config.ApplyClusterSecretValues(map[string]string{"server.agents.signing_key": string(encoded)}, nil); err != nil {
		if s.Log != nil {
			s.Log.Warnf("Rotated agent signing key committed but local secrets mirror could not be updated; shared-secret sync will retry: %v", err)
		}
		return kid, previousKID, queued, nil
	}
	s.clusterSecretStateMu.Lock()
	if s.clusterSecretRevisions == nil {
		s.clusterSecretRevisions = make(map[string]int64)
	}
	s.clusterSecretRevisions["server.agents.signing_key"] = version
	s.clusterSecretVersion = version
	s.clusterSecretStateMu.Unlock()
	return kid, previousKID, queued, nil
}

func (s *Server) revokeAgentSigningKey(ctx context.Context, actor, kid string) (int, error) {
	if s == nil || s.ServerDB == nil || s.Config == nil || actor == "" {
		return 0, errors.New("startup: agent signing-key revocation is unavailable")
	}
	s.configReloadMu.Lock()
	defer s.configReloadMu.Unlock()
	_, currentKID, err := security.AgentSigningPublicKey(s.Config.Server.Agents.SigningKey)
	if err != nil || kid == currentKID {
		return 0, errors.New("startup: invalid agent signing-key revocation")
	}
	queued := 0
	err = database.AppendAgentInstructionBatchesFrom(ctx, s.ServerDB,
		func(ctx context.Context, tx *sql.Tx) ([]database.AgentInstructionBatch, error) {
			batches, buildErr := admin.BuildAgentSigningKeyRevocationTx(ctx, tx, s.Config.Server.Agents.SigningKey, kid)
			queued = len(batches)
			return batches, buildErr
		})
	if err != nil {
		return 0, fmt.Errorf("startup: queue agent signing-key revocation: %w", err)
	}
	return queued, nil
}
