package model

import "time"

// Zone is one org-owned authoritative or forwarding zone.
type Zone struct {
	ID                         int64      `json:"id"`
	OrgID                      int64      `json:"org_id"`
	Name                       string     `json:"name"`
	Kind                       string     `json:"kind"`
	View                       string     `json:"view"`
	Serial                     uint32     `json:"serial"`
	SerialPolicy               string     `json:"serial_policy"`
	MName                      string     `json:"soa_mname"`
	RName                      string     `json:"soa_rname"`
	Refresh                    uint32     `json:"refresh"`
	Retry                      uint32     `json:"retry"`
	Expire                     uint32     `json:"expire"`
	MinimumTTL                 uint32     `json:"minimum_ttl"`
	DefaultTTL                 uint32     `json:"default_ttl"`
	DNSSECEnabled              bool       `json:"dnssec_enabled"`
	NSEC3                      bool       `json:"nsec3"`
	Status                     string     `json:"status"`
	VerificationToken          string     `json:"-"`
	VerificationTokenHash      string     `json:"-"`
	VerificationTokenEncrypted string     `json:"-"`
	VerifiedAt                 *time.Time `json:"verified_at,omitempty"`
	CreatedAt                  time.Time  `json:"created_at"`
	UpdatedAt                  time.Time  `json:"updated_at"`
}

// Record is one DNS resource record stored in presentation format.
type Record struct {
	ID        int64     `json:"id"`
	OrgID     int64     `json:"-"`
	ZoneID    int64     `json:"zone_id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Class     string    `json:"class"`
	TTL       uint32    `json:"ttl"`
	RData     string    `json:"rdata"`
	Priority  int       `json:"priority"`
	Weight    int       `json:"weight"`
	GeoScope  string    `json:"geo_scope,omitempty"`
	Healthy   bool      `json:"healthy"`
	Disabled  bool      `json:"disabled"`
	Comment   string    `json:"comment,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ZoneVersion is an immutable BIND snapshot of one zone state.
type ZoneVersion struct {
	ID        int64     `json:"id"`
	ZoneID    int64     `json:"zone_id"`
	Serial    uint32    `json:"serial"`
	CreatedAt time.Time `json:"created_at"`
	Summary   string    `json:"summary"`
	Content   string    `json:"content,omitempty"`
	Diff      string    `json:"diff,omitempty"`
	Author    string    `json:"-"`
	Source    string    `json:"-"`
	CommitRef string    `json:"-"`
}

// DNSSECKey stores public signing metadata and the encrypted private key.
// Private material is never part of a JSON response.
type DNSSECKey struct {
	ID                  int64      `json:"id"`
	ZoneID              int64      `json:"zone_id"`
	Role                string     `json:"role"`
	Algorithm           uint8      `json:"algorithm"`
	KeyTag              uint16     `json:"key_tag"`
	Flags               uint16     `json:"flags"`
	PublicKey           string     `json:"public_key"`
	PrivateKeyEncrypted string     `json:"-"`
	KeyVersion          int        `json:"key_version"`
	State               string     `json:"state"`
	PublishedAt         *time.Time `json:"published_at,omitempty"`
	ActivatedAt         *time.Time `json:"activated_at,omitempty"`
	RetiredAt           *time.Time `json:"retired_at,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}
