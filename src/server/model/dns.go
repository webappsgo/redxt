package model

import (
	"encoding/json"
	"time"
)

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
	SOATTL                     uint32     `json:"soa_ttl"`
	SOAComment                 string     `json:"soa_comment,omitempty"`
	DefaultTTL                 uint32     `json:"default_ttl"`
	Primaries                  []string   `json:"primaries"`
	AlsoNotify                 []string   `json:"also_notify"`
	AllowTransfer              []string   `json:"allow_transfer"`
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

// DDNSHost is one user-owned dynamic hostname inside an organization.
// Update credentials are never included; only their one-time issuance
// response may expose a plaintext value.
type DDNSHost struct {
	ID           int64      `json:"id"`
	OrgID        int64      `json:"org_id"`
	UserID       int64      `json:"user_id"`
	ZoneID       int64      `json:"zone_id"`
	Hostname     string     `json:"hostname"`
	LastIPv4     string     `json:"last_ipv4,omitempty"`
	LastIPv6     string     `json:"last_ipv6,omitempty"`
	LastTXT      string     `json:"last_txt,omitempty"`
	MXExchange   string     `json:"mx_exchange,omitempty"`
	MXPreference uint16     `json:"mx_preference"`
	CNAMEAlias   string     `json:"cname_alias,omitempty"`
	TTL          uint32     `json:"ttl"`
	Parked       bool       `json:"parked"`
	ParkingPage  string     `json:"parking_page,omitempty"`
	Suspended    bool       `json:"suspended"`
	LastUpdateAt *time.Time `json:"last_update_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// DDNSUpdate is a privacy-preserving record of one host update attempt.
type DDNSUpdate struct {
	ID         int64     `json:"id"`
	HostnameID int64     `json:"hostname_id"`
	Protocol   string    `json:"protocol"`
	ClientIP   string    `json:"client_ip,omitempty"`
	Result     string    `json:"result"`
	Detail     string    `json:"detail,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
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
	PreviousKeyID       int64      `json:"previous_key_id,omitempty"`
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

// TSIGKey stores org-owned message authentication metadata and its encrypted
// shared secret. The secret is never part of API metadata responses.
type TSIGKey struct {
	ID              int64           `json:"id"`
	OrgID           int64           `json:"-"`
	Name            string          `json:"name"`
	Algorithm       string          `json:"algorithm"`
	SecretEncrypted string          `json:"-"`
	KeyVersion      int             `json:"-"`
	Grants          json.RawMessage `json:"grants"`
	ACMEOnly        bool            `json:"acme_only"`
	Deprecated      bool            `json:"deprecated"`
	ExpiresAt       *time.Time      `json:"expires_at,omitempty"`
	LastUsedAt      *time.Time      `json:"last_used_at,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

// GSSTSIGIdentity maps one Kerberos principal to organization-scoped DNS
// update grants. Kerberos secrets remain in the external keytab.
type GSSTSIGIdentity struct {
	ID        int64           `json:"id"`
	OrgID     int64           `json:"-"`
	Principal string          `json:"principal"`
	Realm     string          `json:"realm,omitempty"`
	Grants    json.RawMessage `json:"grants"`
	Enabled   bool            `json:"enabled"`
	CreatedAt time.Time       `json:"created_at"`
}

// SIG0Identity binds a public DNS KEY record to organization-scoped update
// grants. The signing private key remains with the client.
type SIG0Identity struct {
	ID         int64           `json:"id"`
	OrgID      int64           `json:"-"`
	SignerName string          `json:"signer_name"`
	KeyRR      string          `json:"key_rr"`
	Grants     json.RawMessage `json:"grants"`
	Enabled    bool            `json:"enabled"`
	ExpiresAt  *time.Time      `json:"expires_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}
