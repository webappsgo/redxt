package metrics

import "time"

// LokiDeliveryStatus is the only information exposed by the read-only
// outbound Loki status endpoint.
type LokiDeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}
