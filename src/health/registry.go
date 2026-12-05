package health

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync"
)

var registryKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

var registered = struct {
	sync.RWMutex
	checks []registeredCheck
	stats  []registeredStat
}{}

type registeredCheck struct {
	key      string
	critical bool
	probe    func() string
	value    string
}

type registeredStat struct {
	key   string
	probe func() int64
	value int64
}

// RegisteredCheck is a public-safe check value in registration order.
type RegisteredCheck struct {
	Key      string
	Value    string
	Critical bool
}

// RegisteredStat is a public-safe integer counter in registration order.
type RegisteredStat struct {
	Key   string
	Value int64
}

// Register adds a dependency check. Its probe runs only when
// RefreshRegistered is called by the health scheduler, never while a
// health response is being rendered.
func Register(key string, critical bool, fn func() string) error {
	if err := validateRegistryEntry(key, fn != nil); err != nil {
		return err
	}
	if fixedCheckKey(key) {
		return fmt.Errorf("health check key %q is reserved", key)
	}
	registered.Lock()
	defer registered.Unlock()
	for _, check := range registered.checks {
		if check.key == key {
			return fmt.Errorf("health check %q is already registered", key)
		}
	}
	registered.checks = append(registered.checks, registeredCheck{
		key: key, critical: critical, probe: fn, value: CheckError,
	})
	return nil
}

// RegisterStat adds a project counter. Its probe is sampled only when
// RefreshRegistered runs; snapshots read the cached value.
func RegisterStat(key string, fn func() int64) error {
	if err := validateRegistryEntry(key, fn != nil); err != nil {
		return err
	}
	if fixedStatKey(key) {
		return fmt.Errorf("health stat key %q is reserved", key)
	}
	registered.Lock()
	defer registered.Unlock()
	for _, stat := range registered.stats {
		if stat.key == key {
			return fmt.Errorf("health stat %q is already registered", key)
		}
	}
	registered.stats = append(registered.stats, registeredStat{key: key, probe: fn})
	return nil
}

// Unregister removes a dynamic check or stat by key.
func Unregister(key string) {
	registered.Lock()
	defer registered.Unlock()
	for index := range registered.checks {
		if registered.checks[index].key == key {
			registered.checks = append(registered.checks[:index], registered.checks[index+1:]...)
			break
		}
	}
	for index := range registered.stats {
		if registered.stats[index].key == key {
			registered.stats = append(registered.stats[:index], registered.stats[index+1:]...)
			break
		}
	}
}

// MarshalJSON appends project checks to the fixed response fields in
// registration order, preserving the canonical JSON key order.
func (c ChecksInfo) MarshalJSON() ([]byte, error) {
	type fixedChecks ChecksInfo
	base, err := json.Marshal(fixedChecks(c))
	if err != nil || len(c.Registered) == 0 {
		return base, err
	}
	base = base[:len(base)-1]
	for _, check := range c.Registered {
		key, err := json.Marshal(check.Key)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(check.Value)
		if err != nil {
			return nil, err
		}
		base = append(base, ',')
		base = append(base, key...)
		base = append(base, ':')
		base = append(base, value...)
	}
	return append(base, '}'), nil
}

// MarshalJSON appends project counters after the fixed counters in
// registration order, preserving the canonical JSON key order.
func (s StatsInfo) MarshalJSON() ([]byte, error) {
	type fixedStats StatsInfo
	base, err := json.Marshal(fixedStats(s))
	if err != nil || len(s.Registered) == 0 {
		return base, err
	}
	base = base[:len(base)-1]
	for _, stat := range s.Registered {
		key, err := json.Marshal(stat.Key)
		if err != nil {
			return nil, err
		}
		base = append(base, ',')
		base = append(base, key...)
		base = append(base, ':')
		base = strconv.AppendInt(base, stat.Value, 10)
	}
	return append(base, '}'), nil
}

// orderedCheckValues returns a detached ordered list for format renderers.
func OrderedCheckValues(c ChecksInfo) []RegisteredCheck {
	values := make([]RegisteredCheck, 0, 11+len(c.Registered))
	fixed := []RegisteredCheck{
		{Key: "database", Value: c.Database, Critical: true},
		{Key: "cache", Value: c.Cache},
		{Key: "disk", Value: c.Disk},
		{Key: "scheduler", Value: c.Scheduler},
		{Key: "cluster", Value: c.Cluster},
		{Key: "tor", Value: c.Tor},
		{Key: "i2p", Value: c.I2P},
		{Key: "dns_listener", Value: c.DNSListener, Critical: true},
		{Key: "zones", Value: c.Zones, Critical: true},
		{Key: "forwarders", Value: c.Forwarders},
		{Key: "blocklists", Value: c.Blocklists},
	}
	for _, check := range fixed {
		if check.Value != "" {
			values = append(values, check)
		}
	}
	values = append(values, c.Registered...)
	return values
}

func fixedCheckKey(key string) bool {
	switch key {
	case "database", "cache", "disk", "scheduler", "cluster", "tor", "i2p", "dns_listener", "zones", "forwarders", "blocklists":
		return true
	default:
		return false
	}
}

func fixedStatKey(key string) bool {
	switch key {
	case "requests_total", "requests_24h", "active_connections", "queries_total", "queries_24h", "blocked_24h", "zones_total", "records_total", "cache_hit_ratio":
		return true
	default:
		return false
	}
}

// RefreshRegistered samples registered probes. A panic in a dependency
// probe is contained and reported as an error; a panicking stat returns 0.
func RefreshRegistered() {
	registered.Lock()
	checks := append([]registeredCheck(nil), registered.checks...)
	stats := append([]registeredStat(nil), registered.stats...)
	registered.Unlock()

	for i := range checks {
		checks[i].value = callCheckProbe(checks[i].probe)
	}
	for i := range stats {
		stats[i].value = callStatProbe(stats[i].probe)
	}

	registered.Lock()
	defer registered.Unlock()
	for i := range checks {
		for j := range registered.checks {
			if registered.checks[j].key == checks[i].key {
				registered.checks[j].value = checks[i].value
				break
			}
		}
	}
	for i := range stats {
		for j := range registered.stats {
			if registered.stats[j].key == stats[i].key {
				registered.stats[j].value = stats[i].value
				break
			}
		}
	}
}

// RegisteredChecks returns the latest cached check values in registration
// order. It never executes a probe.
func RegisteredChecks() []RegisteredCheck {
	registered.RLock()
	defer registered.RUnlock()
	result := make([]RegisteredCheck, 0, len(registered.checks))
	for _, check := range registered.checks {
		result = append(result, RegisteredCheck{
			Key: check.key, Value: check.value, Critical: check.critical,
		})
	}
	return result
}

// RegisteredStats returns the latest cached counters in registration
// order. It never executes a probe.
func RegisteredStats() []RegisteredStat {
	registered.RLock()
	defer registered.RUnlock()
	result := make([]RegisteredStat, 0, len(registered.stats))
	for _, stat := range registered.stats {
		result = append(result, RegisteredStat{Key: stat.key, Value: stat.value})
	}
	return result
}

func validateRegistryEntry(key string, hasProbe bool) error {
	if !registryKeyPattern.MatchString(key) {
		return fmt.Errorf("invalid health registry key %q", key)
	}
	if !hasProbe {
		return errors.New("health registry probe is nil")
	}
	return nil
}

func callCheckProbe(probe func() string) (value string) {
	defer func() {
		if recover() != nil {
			value = CheckError
		}
	}()
	value = probe()
	switch value {
	case CheckOK, CheckDegraded, CheckError:
		return value
	default:
		return CheckError
	}
}

func callStatProbe(probe func() int64) (value int64) {
	defer func() {
		if recover() != nil || value < 0 {
			value = 0
		}
	}()
	value = probe()
	return value
}
