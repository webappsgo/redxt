package startup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
)

const agentHealthFreshnessIntervals = 3

type agentHealthRegistry struct {
	db *database.DB

	mu            sync.RWMutex
	statuses      map[string]string
	registeredIDs map[string]string
	total         int64
	healthy       int64
	queryFailed   bool
}

func newAgentHealthRegistry(db *database.DB) *agentHealthRegistry {
	return &agentHealthRegistry{
		db:            db,
		statuses:      make(map[string]string),
		registeredIDs: make(map[string]string),
	}
}

func (s *Server) registerAgentHealthChecks() {
	registry := newAgentHealthRegistry(s.ServerDB)
	s.agentHealth = registry
	for _, key := range []string{"agents", "agents_total", "agents_healthy"} {
		health.Unregister(key)
	}
	for _, check := range health.RegisteredChecks() {
		if strings.HasPrefix(check.Key, "agent_") {
			health.Unregister(check.Key)
		}
	}
	if err := health.Register("agents", false, registry.aggregate); err != nil && s.Log != nil {
		s.Log.Warnf("Registering agent fleet health check: %v", err)
	}
	if err := health.RegisterStat("agents_total", registry.totalCount); err != nil && s.Log != nil {
		s.Log.Warnf("Registering agent fleet total: %v", err)
	}
	if err := health.RegisterStat("agents_healthy", registry.healthyCount); err != nil && s.Log != nil {
		s.Log.Warnf("Registering healthy agent count: %v", err)
	}
}

func (r *agentHealthRegistry) refresh(ctx context.Context) error {
	rows, cancel, err := database.QueryContext(ctx, r.db, database.TimeoutSimple,
		`SELECT id, status, interval_seconds, last_seen_at, policy_state FROM agents ORDER BY id`)
	if err != nil {
		r.setQueryFailure()
		return err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	now := time.Now().UTC()
	statuses := make(map[string]string)
	var healthy int64
	for rows.Next() {
		var id, status, policyState string
		var interval int
		var lastSeen any
		if err := rows.Scan(&id, &status, &interval, &lastSeen, &policyState); err != nil {
			r.setQueryFailure()
			return err
		}
		value := health.CheckError
		seenAt := database.ScanTime(lastSeen)
		if interval < 1 {
			interval = 60
		}
		if agentHealthIsFresh(status, seenAt, interval, now) {
			value = health.CheckOK
			if policyState == "key_unknown" {
				value = health.CheckDegraded
			} else {
				healthy++
			}
		}
		statuses[id] = value
	}
	if err := rows.Err(); err != nil {
		r.setQueryFailure()
		return err
	}
	if err := rows.Close(); err != nil {
		r.setQueryFailure()
		return err
	}

	r.mu.Lock()
	previous := r.registeredIDs
	r.registeredIDs = make(map[string]string, len(statuses))
	r.statuses = statuses
	r.total = int64(len(statuses))
	r.healthy = healthy
	r.queryFailed = false
	for id := range statuses {
		key := agentHealthCheckKey(id)
		r.registeredIDs[id] = key
	}
	current := make(map[string]string, len(r.registeredIDs))
	for id, key := range r.registeredIDs {
		current[id] = key
	}
	r.mu.Unlock()

	for id, key := range current {
		if _, exists := previous[id]; exists {
			continue
		}
		agentID := id
		if err := health.Register(key, false, func() string { return r.agentStatus(agentID) }); err != nil {
			return fmt.Errorf("register agent health check %s: %w", key, err)
		}
	}
	for id, key := range previous {
		if _, exists := current[id]; !exists {
			health.Unregister(key)
		}
	}
	return nil
}

func (r *agentHealthRegistry) setQueryFailure() {
	r.mu.Lock()
	r.queryFailed = true
	r.mu.Unlock()
}

func (r *agentHealthRegistry) agentStatus(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.queryFailed {
		return health.CheckError
	}
	if status, ok := r.statuses[id]; ok {
		return status
	}
	return health.CheckError
}

func (r *agentHealthRegistry) aggregate() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.queryFailed {
		return health.CheckError
	}
	if r.total == 0 || r.healthy == r.total {
		return health.CheckOK
	}
	if r.healthy == 0 {
		return health.CheckError
	}
	return health.CheckDegraded
}

func (r *agentHealthRegistry) totalCount() int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.total
}

func (r *agentHealthRegistry) healthyCount() int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.healthy
}

func (r *agentHealthRegistry) unregister() {
	r.mu.Lock()
	registered := r.registeredIDs
	r.registeredIDs = make(map[string]string)
	r.mu.Unlock()
	for _, key := range registered {
		health.Unregister(key)
	}
	health.Unregister("agents")
	health.Unregister("agents_total")
	health.Unregister("agents_healthy")
}

func agentHealthCheckKey(id string) string {
	digest := sha256.Sum256([]byte(id))
	return "agent_" + hex.EncodeToString(digest[:])
}

func agentHealthIsFresh(status string, seenAt time.Time, interval int, now time.Time) bool {
	if status != "online" || seenAt.IsZero() || seenAt.After(now.Add(5*time.Minute)) {
		return false
	}
	if interval < 1 {
		interval = 60
	}
	freshUntil := seenAt.Add(agentHealthFreshnessIntervals * time.Duration(interval) * time.Second)
	return !now.After(freshUntil)
}
