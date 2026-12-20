package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	reddns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/security"
)

type agentDNSZoneState struct {
	zone        reddns.Zone
	records     []string
	lastSuccess time.Time
}

type agentDNSZoneSource struct {
	mu    sync.RWMutex
	zones map[int64]agentDNSZoneState
}

func newAgentDNSZoneSource() *agentDNSZoneSource {
	return &agentDNSZoneSource{zones: make(map[int64]agentDNSZoneState)}
}

func (s *agentDNSZoneSource) AuthoritativeZone(_ context.Context, qname string) (reddns.Zone, bool, error) {
	if s == nil {
		return reddns.Zone{}, false, reddns.ErrNoSource
	}
	qname = mdns.CanonicalName(qname)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best reddns.Zone
	bestLength := -1
	now := time.Now().UTC()
	for _, state := range s.zones {
		if state.lastSuccess.IsZero() || state.zone.Expire == 0 || !now.Before(state.lastSuccess.Add(time.Duration(state.zone.Expire)*time.Second)) {
			continue
		}
		name := mdns.CanonicalName(state.zone.Name)
		if mdns.IsSubDomain(name, qname) && len(name) > bestLength {
			best, bestLength = state.zone, len(name)
		}
	}
	return best, bestLength >= 0, nil
}

func (s *agentDNSZoneSource) ZoneRecords(_ context.Context, zoneID int64) ([]reddns.Record, error) {
	if s == nil {
		return nil, reddns.ErrNoSource
	}
	s.mu.RLock()
	state, ok := s.zones[zoneID]
	s.mu.RUnlock()
	if !ok {
		return nil, nil
	}
	records := make([]reddns.Record, 0, len(state.records))
	for _, value := range state.records {
		rr, err := mdns.NewRR(value)
		if err != nil {
			return nil, fmt.Errorf("agent DNS snapshot contains an invalid record: %w", err)
		}
		presentation := rr.String()
		fields := strings.Fields(presentation)
		if len(fields) < 5 {
			return nil, errors.New("agent DNS snapshot contains an incomplete record")
		}
		rdataOffset := 0
		for headerFields := 0; headerFields < 4; headerFields++ {
			for rdataOffset < len(presentation) && (presentation[rdataOffset] == ' ' || presentation[rdataOffset] == '\t') {
				rdataOffset++
			}
			for rdataOffset < len(presentation) && presentation[rdataOffset] != ' ' && presentation[rdataOffset] != '\t' {
				rdataOffset++
			}
		}
		for rdataOffset < len(presentation) && (presentation[rdataOffset] == ' ' || presentation[rdataOffset] == '\t') {
			rdataOffset++
		}
		ttl, err := parseAgentDNSRecordTTL(fields[1])
		if err != nil {
			return nil, err
		}
		records = append(records, reddns.Record{
			Name: fields[0], TTL: ttl, Class: strings.ToUpper(fields[2]),
			Type: strings.ToUpper(fields[3]), RData: strings.TrimSpace(presentation[rdataOffset:]), Healthy: true,
		})
	}
	return records, nil
}

func parseAgentDNSRecordTTL(value string) (uint32, error) {
	ttl, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("agent DNS snapshot contains an invalid TTL")
	}
	return uint32(ttl), nil
}

type agentDNSStore struct {
	db                    *database.DB
	source                *agentDNSZoneSource
	attemptMu             sync.Mutex
	attemptedAt           map[int64]time.Time
	policyMu              sync.RWMutex
	agentID               string
	instructionPrivateKey string
	assignmentsByZone     map[string]AgentDNSZoneAssignment
	notifyQueue           chan int64
}

func openAgentDNSStore(dataDir string) (*agentDNSStore, error) {
	db, err := database.Open(config.Database{Type: database.DriverSQLite}, filepath.Join(dataDir, "db"), "agent.db", "agent")
	if err != nil {
		return nil, err
	}
	store := &agentDNSStore{
		db: db, source: newAgentDNSZoneSource(), attemptedAt: make(map[int64]time.Time),
		assignmentsByZone: make(map[string]AgentDNSZoneAssignment), notifyQueue: make(chan int64, maxAgentDNSZoneAssignments),
	}
	if err := store.initialize(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func synchronizeAgentDNS(ctx context.Context, store **agentDNSStore, cfg *Config, dataDir string) error {
	if len(cfg.DNSZones) == 0 && *store == nil && !cfg.DNS.Enabled {
		return nil
	}
	if *store == nil {
		opened, err := openAgentDNSStore(dataDir)
		if err != nil {
			return err
		}
		*store = opened
	}
	return syncAgentSecondaryZones(ctx, *store, cfg, cfg.DNSZones)
}

func ensureAgentDNSListener(store *agentDNSStore, cfg *Config, sockets *agentDHCPRelaySockets, service **reddns.Service) error {
	if cfg == nil || !cfg.DNS.Enabled || *service != nil {
		return nil
	}
	if store == nil || sockets == nil || sockets.dnsUDP == nil || sockets.dnsTCP == nil {
		return errors.New("agent DNS listener sockets or snapshot store are unavailable")
	}
	authoritative := reddns.NewAuthoritativeWithSource(store.source)
	authoritative.SetNotifyHandler(store.acceptNotify)
	provider := reddns.NewDynamicTSIGProvider(store.transferCredential)
	udp, tcp := sockets.dnsUDP, sockets.dnsTCP
	sockets.dnsUDP, sockets.dnsTCP = nil, nil
	started, err := reddns.StartDo53WithListeners(udp, tcp, authoritative.Handler(), provider)
	if err != nil {
		return err
	}
	*service = started
	return nil
}

func (s *agentDNSStore) initialize(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("agent DNS database is unavailable")
	}
	statements := []string{
		`CREATE TABLE IF NOT EXISTS agent_dns_zones (
			zone_id INTEGER PRIMARY KEY,
			zone_name TEXT NOT NULL UNIQUE,
			serial INTEGER NOT NULL,
			mname TEXT NOT NULL,
			rname TEXT NOT NULL,
			refresh INTEGER NOT NULL,
			retry INTEGER NOT NULL,
			expire INTEGER NOT NULL,
			minimum_ttl INTEGER NOT NULL,
			soa_ttl INTEGER NOT NULL,
			default_ttl INTEGER NOT NULL,
			last_success_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS agent_dns_records (
			zone_id INTEGER NOT NULL,
			record TEXT NOT NULL,
			PRIMARY KEY (zone_id, record),
			FOREIGN KEY (zone_id) REFERENCES agent_dns_zones(zone_id) ON DELETE NO ACTION
		)`,
	}
	for _, statement := range statements {
		if _, err := database.ExecContext(ctx, s.db, database.TimeoutComplex, statement); err != nil {
			return err
		}
	}
	return s.load(ctx)
}

func (s *agentDNSStore) load(ctx context.Context) error {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT zone_id, zone_name, serial, mname, rname, refresh, retry, expire, minimum_ttl, soa_ttl, default_ttl, last_success_at FROM agent_dns_zones`)
	if err != nil {
		return err
	}
	defer cancel()
	states := make(map[int64]agentDNSZoneState)
	for rows.Next() {
		var state agentDNSZoneState
		var lastSuccess string
		if err := rows.Scan(&state.zone.ID, &state.zone.Name, &state.zone.Serial, &state.zone.MName,
			&state.zone.RName, &state.zone.Refresh, &state.zone.Retry, &state.zone.Expire,
			&state.zone.MinimumTTL, &state.zone.SOATTL, &state.zone.DefaultTTL, &lastSuccess); err != nil {
			_ = rows.Close()
			return err
		}
		state.zone.Kind, state.zone.SerialKnown = "secondary", true
		state.lastSuccess, err = time.Parse(time.RFC3339Nano, lastSuccess)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("decode agent DNS snapshot transfer time: %w", err)
		}
		states[state.zone.ID] = state
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	rows, cancel, err = database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT zone_id, record FROM agent_dns_records ORDER BY zone_id, record`)
	if err != nil {
		return err
	}
	defer cancel()
	for rows.Next() {
		var zoneID int64
		var record string
		if err := rows.Scan(&zoneID, &record); err != nil {
			_ = rows.Close()
			return err
		}
		state, ok := states[zoneID]
		if !ok {
			_ = rows.Close()
			return errors.New("agent DNS snapshot record has no zone")
		}
		state.records = append(state.records, record)
		states[zoneID] = state
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	s.source.mu.Lock()
	s.source.zones = states
	s.source.mu.Unlock()
	return nil
}

func (s *agentDNSStore) current(zoneID int64) (reddns.Zone, []mdns.RR, bool, error) {
	s.source.mu.RLock()
	state, ok := s.source.zones[zoneID]
	s.source.mu.RUnlock()
	if !ok {
		return reddns.Zone{}, nil, false, nil
	}
	records := make([]mdns.RR, 0, len(state.records))
	for _, value := range state.records {
		rr, err := mdns.NewRR(value)
		if err != nil {
			return reddns.Zone{}, nil, false, err
		}
		records = append(records, rr)
	}
	return state.zone, records, true, nil
}

func (s *agentDNSStore) replace(ctx context.Context, snapshot reddns.SecondarySnapshot) error {
	if s == nil || s.db == nil || snapshot.Zone.ID < 1 || snapshot.Zone.Kind != "secondary" || !snapshot.Zone.SerialKnown {
		return errors.New("invalid agent secondary snapshot")
	}
	records := make([]string, len(snapshot.Records))
	for i, record := range snapshot.Records {
		if record == nil {
			return errors.New("agent secondary snapshot contains a nil record")
		}
		records[i] = record.String()
	}
	sort.Strings(records)
	zone := snapshot.Zone
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if snapshot.NoChange {
		s.source.mu.RLock()
		previous := s.source.zones[zone.ID]
		s.source.mu.RUnlock()
		if previous.lastSuccess.IsZero() {
			return errors.New("agent secondary no-change snapshot has no prior transfer")
		}
		now = time.Now().UTC().Format(time.RFC3339Nano)
	}
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO agent_dns_zones (zone_id, zone_name, serial, mname, rname, refresh, retry, expire, minimum_ttl, soa_ttl, default_ttl, last_success_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(zone_id) DO UPDATE SET zone_name=excluded.zone_name, serial=excluded.serial, mname=excluded.mname,
			rname=excluded.rname, refresh=excluded.refresh, retry=excluded.retry, expire=excluded.expire,
			minimum_ttl=excluded.minimum_ttl, soa_ttl=excluded.soa_ttl, default_ttl=excluded.default_ttl, last_success_at=excluded.last_success_at`,
			zone.ID, zone.Name, zone.Serial, zone.MName, zone.RName, zone.Refresh, zone.Retry, zone.Expire,
			zone.MinimumTTL, zone.SOATTL, zone.DefaultTTL, now)
		if err != nil {
			return err
		}
		if !snapshot.NoChange {
			if _, err := tx.ExecContext(ctx, `DELETE FROM agent_dns_records WHERE zone_id = ?`, zone.ID); err != nil {
				return err
			}
			for _, record := range records {
				if _, err := tx.ExecContext(ctx, `INSERT INTO agent_dns_records (zone_id, record) VALUES (?, ?)`, zone.ID, record); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	lastSuccess, err := time.Parse(time.RFC3339Nano, now)
	if err != nil {
		return err
	}
	state := agentDNSZoneState{zone: zone, lastSuccess: lastSuccess}
	if snapshot.NoChange {
		s.source.mu.RLock()
		state.records = append([]string(nil), s.source.zones[zone.ID].records...)
		s.source.mu.RUnlock()
	} else {
		state.records = records
	}
	s.source.mu.Lock()
	s.source.zones[zone.ID] = state
	s.source.mu.Unlock()
	return nil
}

func (s *agentDNSStore) removeUnassigned(ctx context.Context, assignments []AgentDNSZoneAssignment) error {
	keep := make(map[int64]struct{}, len(assignments))
	for _, assignment := range assignments {
		keep[assignment.ZoneID] = struct{}{}
	}
	s.source.mu.RLock()
	var remove []int64
	for id := range s.source.zones {
		if _, ok := keep[id]; !ok {
			remove = append(remove, id)
		}
	}
	s.source.mu.RUnlock()
	if len(remove) == 0 {
		return nil
	}
	if err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		for _, id := range remove {
			if _, err := tx.ExecContext(ctx, `DELETE FROM agent_dns_records WHERE zone_id = ?`, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM agent_dns_zones WHERE zone_id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.source.mu.Lock()
	for _, id := range remove {
		delete(s.source.zones, id)
	}
	s.source.mu.Unlock()
	return nil
}

func (s *agentDNSStore) updatePolicy(cfg *Config, assignments []AgentDNSZoneAssignment) {
	s.policyMu.Lock()
	s.agentID = cfg.Identity.AgentID
	s.instructionPrivateKey = cfg.Auth.InstructionPrivateKey
	s.assignmentsByZone = make(map[string]AgentDNSZoneAssignment, len(assignments))
	for _, assignment := range assignments {
		s.assignmentsByZone[mdns.CanonicalName(assignment.ZoneName)] = assignment
	}
	s.policyMu.Unlock()
}

func (s *agentDNSStore) transferCredential(keyName string) (reddns.TSIGCredential, error) {
	if s == nil {
		return reddns.TSIGCredential{}, errors.New("agent DNS transfer policy is unavailable")
	}
	s.policyMu.RLock()
	assignments := make([]AgentDNSZoneAssignment, 0)
	for _, assignment := range s.assignmentsByZone {
		if mdns.CanonicalName(assignment.TransferKey.Name) != mdns.CanonicalName(keyName) {
			continue
		}
		assignments = append(assignments, assignment)
	}
	agentID, encodedPrivateKey := s.agentID, s.instructionPrivateKey
	s.policyMu.RUnlock()
	if len(assignments) == 0 {
		return reddns.TSIGCredential{}, errors.New("agent DNS transfer key is not assigned")
	}
	privateKey, err := decodeAgentInstructionPrivateKey(encodedPrivateKey)
	if err != nil {
		return reddns.TSIGCredential{}, errors.New("agent DNS transfer encryption key is unavailable")
	}
	defer clear(privateKey)
	var credential reddns.TSIGCredential
	var secret []byte
	for _, assignment := range assignments {
		candidate, decryptErr := security.DecryptAgentSecret(privateKey,
			agentDNSZoneSecretContext(agentID, assignment.ZoneID, assignment.ZoneName), assignment.TransferKey.Secret)
		if decryptErr != nil {
			clear(secret)
			return reddns.TSIGCredential{}, errors.New("agent DNS transfer key authentication failed")
		}
		if secret == nil {
			secret = candidate
			credential.Algorithm = assignment.TransferKey.Algorithm
			continue
		}
		if !strings.EqualFold(credential.Algorithm, assignment.TransferKey.Algorithm) || subtle.ConstantTimeCompare(secret, candidate) != 1 {
			clear(candidate)
			clear(secret)
			return reddns.TSIGCredential{}, errors.New("agent DNS transfer key is ambiguous")
		}
		clear(candidate)
	}
	credential.Secret = string(secret)
	clear(secret)
	return credential, nil
}

func (s *agentDNSStore) acceptNotify(_ context.Context, keyName, zoneName string) (bool, error) {
	if s == nil {
		return false, nil
	}
	zoneName = mdns.CanonicalName(zoneName)
	s.policyMu.RLock()
	assignment, found := s.assignmentsByZone[zoneName]
	accepted := found && mdns.CanonicalName(assignment.TransferKey.Name) == mdns.CanonicalName(keyName)
	s.policyMu.RUnlock()
	if !accepted {
		return false, nil
	}
	select {
	case s.notifyQueue <- assignment.ZoneID:
		return true, nil
	default:
		return false, errors.New("agent DNS NOTIFY queue is full")
	}
}

func syncAgentSecondaryZones(ctx context.Context, store *agentDNSStore, cfg *Config, assignments []AgentDNSZoneAssignment, forceZoneIDs ...int64) error {
	if store == nil || cfg == nil {
		return errors.New("agent DNS synchronization is unavailable")
	}
	store.updatePolicy(cfg, assignments)
	if err := store.removeUnassigned(ctx, assignments); err != nil {
		return err
	}
	privateKey, err := decodeAgentInstructionPrivateKey(cfg.Auth.InstructionPrivateKey)
	if err != nil && len(assignments) > 0 {
		return errors.New("agent DNS instruction encryption key is unavailable")
	}
	var failures []string
	forced := make(map[int64]struct{}, len(forceZoneIDs))
	for _, zoneID := range forceZoneIDs {
		forced[zoneID] = struct{}{}
	}
	for _, assignment := range assignments {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, force := forced[assignment.ZoneID]
		if !store.transferDue(assignment, time.Now().UTC(), force) {
			continue
		}
		store.markTransferAttempt(assignment.ZoneID, time.Now().UTC())
		secretBytes, err := security.DecryptAgentSecret(privateKey,
			agentDNSZoneSecretContext(cfg.Identity.AgentID, assignment.ZoneID, assignment.ZoneName), assignment.TransferKey.Secret)
		if err != nil {
			failures = append(failures, fmt.Sprintf("zone %d secret authentication failed", assignment.ZoneID))
			continue
		}
		secret := string(secretBytes)
		clear(secretBytes)
		currentZone, currentRecords, exists, currentErr := store.current(assignment.ZoneID)
		if currentErr != nil {
			failures = append(failures, fmt.Sprintf("zone %d snapshot is invalid", assignment.ZoneID))
			continue
		}
		zone := reddns.Zone{ID: assignment.ZoneID, Name: assignment.ZoneName, Kind: "secondary"}
		if exists {
			zone = currentZone
		}
		snapshot, transferErr := reddns.FetchSecondarySnapshot(ctx, zone, assignment.Primaries,
			currentRecords, assignment.TransferKey.Name, assignment.TransferKey.Algorithm, secret)
		if transferErr != nil {
			failures = append(failures, fmt.Sprintf("zone %d transfer failed", assignment.ZoneID))
			continue
		}
		if snapshot.Zone.ID != assignment.ZoneID {
			snapshot.Zone.ID = assignment.ZoneID
		}
		if err := store.replace(ctx, snapshot); err != nil {
			failures = append(failures, fmt.Sprintf("zone %d snapshot persistence failed", assignment.ZoneID))
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func (s *agentDNSStore) transferDue(assignment AgentDNSZoneAssignment, now time.Time, force bool) bool {
	if s == nil {
		return false
	}
	if force {
		return true
	}
	s.attemptMu.Lock()
	defer s.attemptMu.Unlock()
	if attempted := s.attemptedAt[assignment.ZoneID]; !attempted.IsZero() && now.Before(attempted.Add(time.Duration(assignment.RetrySecond)*time.Second)) {
		return false
	}
	s.source.mu.RLock()
	state, exists := s.source.zones[assignment.ZoneID]
	s.source.mu.RUnlock()
	if exists && !state.lastSuccess.IsZero() && now.Before(state.lastSuccess.Add(time.Duration(assignment.RefreshSecond)*time.Second)) {
		return false
	}
	return true
}

func (s *agentDNSStore) markTransferAttempt(zoneID int64, at time.Time) {
	s.attemptMu.Lock()
	s.attemptedAt[zoneID] = at
	s.attemptMu.Unlock()
}
