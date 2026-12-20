package model

import "time"

// QueryLog is a privacy-filtered summary of one DNS query event.
// ClientIP contains only the prefix anonymized before the row was stored.
type QueryLog struct {
	ID           int64     `json:"id"`
	ZoneID       int64     `json:"zone_id"`
	ClientIP     string    `json:"client_ip"`
	Transport    string    `json:"transport"`
	QName        string    `json:"qname"`
	QType        string    `json:"qtype"`
	RCode        string    `json:"rcode"`
	AnswerCount  int       `json:"answer_count"`
	Answer       []string  `json:"answer"`
	PolicyHit    string    `json:"policy_hit"`
	DNSSECStatus string    `json:"dnssec_status"`
	CacheHit     bool      `json:"cache_hit"`
	LatencyUS    int64     `json:"latency_us"`
	CreatedAt    time.Time `json:"created_at"`
}

// OrgQueryAnalytics summarizes retained DNS query volume and latency for one organization.
type OrgQueryAnalytics struct {
	QueryCount       int64   `json:"query_count"`
	AverageLatencyUS float64 `json:"average_latency_us"`
}
