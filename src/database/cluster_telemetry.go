package database

import (
	"encoding/json"
	"fmt"
)

// NodeSystemInfo is the public-safe system sample reported in a cluster heartbeat.
type NodeSystemInfo struct {
	CPUPercent       *float64 `json:"cpu_percent,omitempty"`
	MemoryUsedBytes  *int64   `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes *int64   `json:"memory_total_bytes,omitempty"`
	DiskUsedBytes    *int64   `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *int64   `json:"disk_total_bytes,omitempty"`
}

// NodeDatabaseInfo records the node's local database probe in its heartbeat.
type NodeDatabaseInfo struct {
	Status    string `json:"status"`
	LatencyMS *int64 `json:"latency_ms"`
}

// NodeTorInfo records the hidden-service state without exposing private config.
type NodeTorInfo struct {
	Status       string  `json:"status"`
	OnionAddress *string `json:"onion_address"`
}

func encodeNodeTelemetry(node Node) (string, string, string, error) {
	system, err := json.Marshal(node.SystemInfo)
	if err != nil {
		return "", "", "", err
	}
	database, err := json.Marshal(node.DatabaseInfo)
	if err != nil {
		return "", "", "", err
	}
	tor, err := json.Marshal(node.TorInfo)
	if err != nil {
		return "", "", "", err
	}
	return string(system), string(database), string(tor), nil
}

func decodeNodeTelemetry(node *Node, system, database, tor any) error {
	if err := decodeNodeTelemetryJSON(system, &node.SystemInfo); err != nil {
		return fmt.Errorf("system info: %w", err)
	}
	if err := decodeNodeTelemetryJSON(database, &node.DatabaseInfo); err != nil {
		return fmt.Errorf("database info: %w", err)
	}
	if err := decodeNodeTelemetryJSON(tor, &node.TorInfo); err != nil {
		return fmt.Errorf("tor info: %w", err)
	}
	return nil
}

func decodeNodeTelemetryJSON(value any, target any) error {
	var data []byte
	switch typed := value.(type) {
	case nil:
		return nil
	case []byte:
		data = typed
	case string:
		data = []byte(typed)
	default:
		return fmt.Errorf("unexpected JSON value type %T", value)
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, target)
}
