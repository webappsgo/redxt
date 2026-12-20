package admin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	dnsstore "github.com/webappsgo/redxt/src/server/store"
	userservice "github.com/webappsgo/redxt/src/service"
)

type agentDNSZoneFingerprint struct {
	ZoneID          int64    `json:"zone_id"`
	OrgID           int64    `json:"org_id"`
	ZoneName        string   `json:"zone_name"`
	Serial          uint32   `json:"serial"`
	Primaries       []string `json:"primaries"`
	Refresh         uint32   `json:"refresh"`
	Retry           uint32   `json:"retry"`
	Expire          uint32   `json:"expire"`
	TSIGKeyID       int64    `json:"tsig_key_id"`
	TSIGKeyName     string   `json:"tsig_key_name"`
	TSIGAlgorithm   string   `json:"tsig_algorithm"`
	TSIGKeyVersion  int      `json:"tsig_key_version"`
	TSIGSecretStore string   `json:"tsig_secret_store"`
}

type agentDNSDesiredState struct {
	AgentID string                    `json:"agent_id"`
	Scope   string                    `json:"scope"`
	OwnerID string                    `json:"owner_id,omitempty"`
	Mode    string                    `json:"zone_scope"`
	ZoneIDs []int64                   `json:"zone_ids"`
	Zones   []agentDNSZoneFingerprint `json:"zones"`
}

// SyncOrgAgentDNSZonePolicy queues a signed replacement when an org agent's
// selected secondary zones or their transfer settings change.
func (s *Service) SyncOrgAgentDNSZonePolicy(ctx context.Context, orgID int64, agent OrgAgent, signingKey string) error {
	return s.syncAgentDNSZonePolicy(ctx, agent.ID, "org", strconv.FormatInt(orgID, 10), orgID, agent.ZoneScope, agent.ZoneIDs, signingKey)
}

// SyncUserAgentDNSZonePolicy queues a signed replacement for the user's
// personal-organization secondary zones.
func (s *Service) SyncUserAgentDNSZonePolicy(ctx context.Context, userID int64, agent OrgAgent, signingKey string) error {
	orgID, err := s.userPersonalOrgID(ctx, userID)
	if err != nil {
		return err
	}
	return s.syncAgentDNSZonePolicy(ctx, agent.ID, "user", strconv.FormatInt(userID, 10), orgID, agent.ZoneScope, agent.ZoneIDs, signingKey)
}

// SyncAdminAgentDNSZonePolicy queues a signed replacement for all active
// secondary zones available to a server-admin-owned service agent.
func (s *Service) SyncAdminAgentDNSZonePolicy(ctx context.Context, agentID, signingKey string) error {
	var zoneScope, encodedZoneIDs string
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&zoneScope, &encodedZoneIDs)
	}, `SELECT zone_scope, zone_ids FROM agents WHERE id = ? AND scope = 'admin'`, agentID)
	if err != nil {
		return ErrAgentNotFound
	}
	zoneIDs := []int64{}
	if json.Unmarshal([]byte(encodedZoneIDs), &zoneIDs) != nil {
		return ErrAgentInvalid
	}
	return s.syncAgentDNSZonePolicy(ctx, agentID, "admin", "", 0, zoneScope, zoneIDs, signingKey)
}

func (s *Service) syncAgentDNSZonePolicy(ctx context.Context, agentID, scope, ownerID string, orgID int64, zoneScope string, zoneIDs []int64, signingKey string) error {
	if s == nil || s.store == nil || s.serverDB == nil || agentID == "" {
		return ErrAgentNotFound
	}
	var encodedPublicKey string
	query := `SELECT instruction_public_key FROM agents WHERE id = ? AND scope = ? AND status <> 'pending'`
	args := []any{agentID, scope}
	if scope != "admin" {
		query += ` AND owner_id = ?`
		args = append(args, ownerID)
	}
	if err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&encodedPublicKey)
	}, query, args...); err != nil {
		return ErrAgentNotFound
	}
	if encodedPublicKey == "" {
		return nil
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(encodedPublicKey)
	if err != nil || len(publicKey) != 32 || security.ValidateAgentEncryptionPublicKey(publicKey) != nil ||
		base64.RawURLEncoding.EncodeToString(publicKey) != encodedPublicKey {
		return ErrAgentInvalid
	}
	if zoneScope != "all" && zoneScope != "selected" {
		return ErrAgentInvalid
	}
	selected := make(map[int64]struct{}, len(zoneIDs))
	for _, zoneID := range zoneIDs {
		if zoneID < 1 {
			return ErrAgentInvalid
		}
		selected[zoneID] = struct{}{}
	}
	if zoneScope == "all" && len(selected) != 0 || zoneScope == "selected" && len(selected) == 0 {
		return ErrAgentInvalid
	}
	now := time.Now().UTC()
	orgIDs := []int64{}
	if orgID != 0 {
		orgIDs = append(orgIDs, orgID)
	} else {
		rows, cancel, queryErr := database.QueryContext(ctx, s.store.db, database.TimeoutComplex, `SELECT id FROM organizations ORDER BY id`)
		if queryErr != nil {
			return queryErr
		}
		for rows.Next() {
			var id int64
			if scanErr := rows.Scan(&id); scanErr != nil {
				_ = rows.Close()
				cancel()
				return scanErr
			}
			orgIDs = append(orgIDs, id)
		}
		rowsErr := rows.Err()
		_ = rows.Close()
		cancel()
		if rowsErr != nil {
			return rowsErr
		}
	}
	state := agentDNSDesiredState{
		AgentID: agentID, Scope: scope, OwnerID: ownerID, Mode: zoneScope,
		ZoneIDs: append([]int64(nil), zoneIDs...), Zones: []agentDNSZoneFingerprint{},
	}
	assignments := make([]agentDNSZoneAssignment, 0)
	dnsData := dnsstore.New(s.store.db)
	for _, currentOrgID := range orgIDs {
		zones, listErr := dnsData.ListOrgZones(ctx, currentOrgID)
		if listErr != nil {
			return listErr
		}
		keys, keyErr := dnsData.ListTSIGKeys(ctx, currentOrgID)
		if keyErr != nil {
			return keyErr
		}
		for _, zone := range zones {
			if zone.Kind != "secondary" || zone.Status != "active" || zone.ID < 1 || zone.Name == "" {
				continue
			}
			if zoneScope == "selected" {
				if _, ok := selected[zone.ID]; !ok {
					continue
				}
			}
			key, found := agentTransferTSIGKey(keys, zone, now)
			if !found {
				continue
			}
			if s.mfaCipher == nil {
				return fmt.Errorf("admin: encryption key ring unavailable for assigned DNS zone")
			}
			secret, decryptErr := s.mfaCipher.Decrypt(key.SecretEncrypted)
			if decryptErr != nil || len(secret) == 0 {
				clear(secret)
				return fmt.Errorf("admin: assigned DNS transfer key cannot be decrypted")
			}
			zoneName := mdns.CanonicalName(zone.Name)
			secretContext := fmt.Sprintf("%s\x00%d\x00%s", agentID, zone.ID, zoneName)
			envelope, encryptErr := security.EncryptAgentSecret(publicKey, secretContext, secret)
			clear(secret)
			if encryptErr != nil {
				return encryptErr
			}
			assignments = append(assignments, agentDNSZoneAssignment{
				ZoneID: zone.ID, ZoneName: zoneName, Primaries: append([]string(nil), zone.Primaries...),
				RefreshSecond: zone.Refresh, RetrySecond: zone.Retry, ExpireSecond: zone.Expire,
				TransferKey: agentDNSZoneTransferKey{Name: mdns.CanonicalName(key.Name), Algorithm: strings.ToLower(key.Algorithm), Secret: envelope},
			})
			state.Zones = append(state.Zones, agentDNSZoneFingerprint{
				ZoneID: zone.ID, OrgID: currentOrgID, ZoneName: zoneName, Serial: zone.Serial,
				Primaries: append([]string(nil), zone.Primaries...), Refresh: zone.Refresh, Retry: zone.Retry,
				Expire: zone.Expire, TSIGKeyID: key.ID, TSIGKeyName: key.Name,
				TSIGAlgorithm: key.Algorithm, TSIGKeyVersion: key.KeyVersion, TSIGSecretStore: key.SecretEncrypted,
			})
		}
	}
	body, err := json.Marshal(struct {
		Assignments []agentDNSZoneAssignment `json:"assignments"`
	}{Assignments: assignments})
	if err != nil {
		return err
	}
	fingerprint, err := json.Marshal(state)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(fingerprint)
	_, err = QueueAgentInstructionIfChanged(ctx, s.serverDB, signingKey, agentID, "dns.zone_assignment", body,
		now.Add(30*24*time.Hour), hex.EncodeToString(digest[:]))
	return err
}

func agentTransferTSIGKey(keys []model.TSIGKey, zone model.Zone, now time.Time) (model.TSIGKey, bool) {
	var selected *model.TSIGKey
	for i := range keys {
		key := &keys[i]
		if key.Deprecated && !userservice.IsLegacyTSIGAlgorithm(key.Algorithm) || key.ACMEOnly || key.ExpiresAt != nil && !key.ExpiresAt.After(now) {
			continue
		}
		var grants []userservice.TSIGGrant
		if json.Unmarshal(key.Grants, &grants) != nil {
			continue
		}
		allowed := false
		for _, grant := range grants {
			if mdns.CanonicalName(grant.Zone) == mdns.CanonicalName(zone.Name) &&
				hasAgentTransferAction(grant.Actions) && len(grant.Names) == 0 && len(grant.Types) == 0 {
				allowed = true
				break
			}
		}
		if !allowed {
			continue
		}
		if selected != nil {
			return model.TSIGKey{}, false
		}
		selected = key
	}
	if selected == nil {
		return model.TSIGKey{}, false
	}
	return *selected, true
}

func hasAgentTransferAction(actions []string) bool {
	for _, action := range actions {
		if action == "transfer" {
			return true
		}
	}
	return false
}
