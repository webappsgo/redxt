package model

import "time"

// ZoneTemplate is an organization-owned blueprint for creating DNS zones.
type ZoneTemplate struct {
	ID          int64                  `json:"id"`
	OrgID       int64                  `json:"org_id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Variables   []ZoneTemplateVariable `json:"variables"`
	Records     []ZoneTemplateRecord   `json:"records"`
	CreatedAt   time.Time              `json:"created_at"`
}

// ZoneTemplateVariable declares a value substituted into a record blueprint.
type ZoneTemplateVariable struct {
	Name        string `json:"name"`
	Default     string `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
}

// ZoneTemplateRecord is one record blueprint. Its owner and RData may contain
// placeholders declared in the template's Variables list.
type ZoneTemplateRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	RData string `json:"rdata"`
}
