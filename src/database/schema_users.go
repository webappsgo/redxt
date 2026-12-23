package database

import "slices"

// usersTables is the full users.db object list: accounts and organizations
// first, then the org-owned DNS data that depends on them by foreign key.
var usersTables = slices.Concat(usersCoreTables, usersDNSTables)

// usersUpdates is the full users.db additive update list. The same PART 10
// rules apply as for serverUpdates: idempotent, defaulted, add-only.
var usersUpdates = slices.Concat(usersCoreUpdates, usersDNSUpdates)

// usersCoreTables holds accounts, sessions, and organizations. Per the PART 5
// "Full Database Schema Summary" rule, anything a user owns lives here.
var usersCoreTables = []string{
	// admins holds the server administrator accounts. password_hash is an
	// Argon2id encoded string ("$argon2id$v=19$m=...,t=...,p=...$salt$hash"),
	// which carries its own parameters and salt, so no separate columns are
	// needed and no plaintext ever reaches the database.
	`CREATE TABLE IF NOT EXISTS admins (
		id             INTEGER PRIMARY KEY,
		username       TEXT NOT NULL UNIQUE,
		email          TEXT NOT NULL DEFAULT '',
		email_verified INTEGER NOT NULL DEFAULT 1,
		notification_email TEXT,
		notification_email_verified INTEGER NOT NULL DEFAULT 1,
		password_hash  TEXT NOT NULL,
		password_changed_at TIMESTAMP DEFAULT NULL,
		must_change_pw INTEGER NOT NULL DEFAULT 0,
		disabled       INTEGER NOT NULL DEFAULT 0,
		failed_logins  INTEGER NOT NULL DEFAULT 0,
		locked_until   TIMESTAMP,
		permanent_locked INTEGER NOT NULL DEFAULT 0,
		source         TEXT NOT NULL DEFAULT 'local',
		external_id    TEXT NOT NULL DEFAULT '',
		groups         TEXT NOT NULL DEFAULT '[]',
		last_sync      TIMESTAMP,
		last_login_at  TIMESTAMP,
		created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS admin_setup_state (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		setup_complete INTEGER NOT NULL DEFAULT 0,
		admin_id INTEGER NOT NULL DEFAULT 0,
		account_done INTEGER NOT NULL DEFAULT 0,
		api_token_hash TEXT NOT NULL DEFAULT '',
		api_token_prefix TEXT NOT NULL DEFAULT '',
		api_token_last4 TEXT NOT NULL DEFAULT '',
		token_acknowledged INTEGER NOT NULL DEFAULT 0,
		config_done INTEGER NOT NULL DEFAULT 0,
		two_factor_required INTEGER NOT NULL DEFAULT 0,
		security_done INTEGER NOT NULL DEFAULT 0,
		services_done INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,

	// partial_sessions hold only the hash of the short-lived credential used
	// between password authentication and completion of a second factor. The
	// account type is explicit because admins and users have separate tables.
	`CREATE TABLE IF NOT EXISTS partial_sessions (
		token_hash   TEXT PRIMARY KEY,
		account_type TEXT NOT NULL CHECK(account_type IN ('admin', 'user')),
		account_id   INTEGER NOT NULL,
		ip_address   TEXT NOT NULL DEFAULT '',
		user_agent   TEXT NOT NULL DEFAULT '',
		source       TEXT NOT NULL DEFAULT 'local',
		idp_sid      TEXT NOT NULL DEFAULT '',
		idp_sub      TEXT NOT NULL DEFAULT '',
		created_at   TIMESTAMP NOT NULL,
		expires_at   TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires ON partial_sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS account_login_failures (
		id           INTEGER PRIMARY KEY,
		account_kind TEXT NOT NULL CHECK(account_kind IN ('user', 'admin')),
		account_id   INTEGER NOT NULL,
		failed_at    TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_account_login_failures_window ON account_login_failures(account_kind, account_id, failed_at)`,
	// admin_preferences stores each administrator's own appearance settings.
	`CREATE TABLE IF NOT EXISTS admin_preferences (
		admin_id       INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
		theme          TEXT NOT NULL DEFAULT 'dark',
		font_size      TEXT NOT NULL DEFAULT 'medium',
		reduce_motion  INTEGER NOT NULL DEFAULT 0,
		date_format    TEXT NOT NULL DEFAULT 'auto',
		time_format    TEXT NOT NULL DEFAULT 'auto',
		notifications TEXT NOT NULL DEFAULT '{}',
		updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS admin_notifications (
		id         TEXT PRIMARY KEY,
		admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
		level      TEXT NOT NULL CHECK(level IN ('success', 'info', 'warning', 'error', 'security')),
		title      TEXT NOT NULL,
		body       TEXT NOT NULL DEFAULT '',
		link       TEXT NOT NULL DEFAULT '',
		read_at    TIMESTAMP,
		created_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_unread ON admin_notifications(admin_id, read_at)`,
	`CREATE TABLE IF NOT EXISTS admin_passkeys (
		id                 INTEGER PRIMARY KEY,
		public_id          TEXT NOT NULL DEFAULT '' UNIQUE,
		admin_id           INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
		credential_id      TEXT NOT NULL UNIQUE,
		public_key         TEXT NOT NULL,
		sign_count         INTEGER NOT NULL DEFAULT 0,
		name               TEXT NOT NULL DEFAULT '',
		transports         TEXT NOT NULL DEFAULT '[]',
		confirmed          INTEGER NOT NULL DEFAULT 0,
		pending_expires_at TIMESTAMP,
		acknowledgement_hash TEXT NOT NULL DEFAULT '',
		recovery_digest    TEXT NOT NULL DEFAULT '',
		recovery_codes     TEXT NOT NULL DEFAULT '[]',
		created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_used_at       TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_passkeys_admin ON admin_passkeys(admin_id)`,
	`CREATE TABLE IF NOT EXISTS admin_recovery_codes (
		id         INTEGER PRIMARY KEY,
		admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
		code_hash  TEXT NOT NULL,
		used_at    TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_recovery_codes_admin ON admin_recovery_codes(admin_id, used_at)`,
	`CREATE TABLE IF NOT EXISTS admin_passkey_challenges (
		admin_id          INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
		challenge         TEXT NOT NULL DEFAULT '',
		challenge_id_hash TEXT NOT NULL DEFAULT '',
		challenge_id_encrypted TEXT NOT NULL DEFAULT '',
		options_json      TEXT NOT NULL DEFAULT '',
		session_data      TEXT NOT NULL DEFAULT '',
		origin            TEXT NOT NULL DEFAULT '',
		rp_id             TEXT NOT NULL DEFAULT '',
		name              TEXT NOT NULL DEFAULT '',
		purpose           TEXT NOT NULL DEFAULT 'registration',
		partial_token_hash TEXT NOT NULL DEFAULT '',
		created_at        TIMESTAMP NOT NULL,
		expires_at        TIMESTAMP NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS admin_primary_passkey_challenges (
		challenge_id_hash TEXT PRIMARY KEY,
		session_data      TEXT NOT NULL,
		origin            TEXT NOT NULL,
		rp_id             TEXT NOT NULL,
		created_at        TIMESTAMP NOT NULL,
		expires_at        TIMESTAMP NOT NULL
	)`,

	// users holds the regular end-user accounts (PART 34). password_hash is
	// an Argon2id encoded string, as for admins. locked_until drives the
	// brute-force lockout; failed_logins is the counter behind it.
	// visibility is the PART 34 profile privacy setting, "public" or
	// "private"; a private profile answers 404 rather than 403 so its
	// existence is not disclosed. org_visibility is the PART 35 switch
	// that lets a private user still show basic info to fellow org
	// members. notification_email is optional and falls back to the
	// account email, which is the security-critical address.
	`CREATE TABLE IF NOT EXISTS users (
		id                 INTEGER PRIMARY KEY,
		username           TEXT NOT NULL UNIQUE,
		email              TEXT NOT NULL UNIQUE,
		email_verified     INTEGER NOT NULL DEFAULT 0,
		notification_email TEXT NOT NULL DEFAULT '',
		password_hash      TEXT NOT NULL,
		display_name       TEXT NOT NULL DEFAULT '',
		bio                TEXT NOT NULL DEFAULT '',
		location           TEXT NOT NULL DEFAULT '',
		website            TEXT NOT NULL DEFAULT '',
		avatar_url         TEXT NOT NULL DEFAULT '',
		avatar_type        TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload')),
		timezone           TEXT NOT NULL DEFAULT '',
		role               TEXT NOT NULL DEFAULT 'user',
		visibility         TEXT NOT NULL DEFAULT 'public',
		org_visibility     INTEGER NOT NULL DEFAULT 1,
		status             TEXT NOT NULL DEFAULT 'active',
		account_status     TEXT NOT NULL DEFAULT 'active',
		failed_logins      INTEGER NOT NULL DEFAULT 0,
		locked_until       TIMESTAMP,
		password_changed_at TIMESTAMP,
		must_change_pw     INTEGER NOT NULL DEFAULT 0,
		source             TEXT NOT NULL DEFAULT 'local',
		external_id        TEXT NOT NULL DEFAULT '',
		groups             TEXT NOT NULL DEFAULT '[]',
		last_sync          TIMESTAMP,
		last_login_at      TIMESTAMP,
		created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS user_notifications (
		id         TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		level      TEXT NOT NULL CHECK(level IN ('success', 'info', 'warning', 'error', 'security')),
		title      TEXT NOT NULL,
		body       TEXT NOT NULL DEFAULT '',
		link       TEXT NOT NULL DEFAULT '',
		read_at    TIMESTAMP,
		created_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id, created_at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_unread ON user_notifications(user_id, read_at)`,
	`CREATE TABLE IF NOT EXISTS user_avatars (
		user_id      INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE NO ACTION,
		mime_type    TEXT NOT NULL DEFAULT 'image/png' CHECK (mime_type = 'image/png'),
		original_png BLOB NOT NULL,
		size_256     BLOB NOT NULL,
		size_128     BLOB NOT NULL,
		size_64      BLOB NOT NULL,
		size_32      BLOB NOT NULL,
		updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS password_history (
		id           INTEGER PRIMARY KEY,
		account_kind TEXT NOT NULL CHECK(account_kind IN ('admin', 'user')),
		account_id   INTEGER NOT NULL,
		hash         TEXT NOT NULL,
		created_at   INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_password_history_owner ON password_history(account_kind, account_id, created_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`,
	`CREATE TABLE IF NOT EXISTS user_activations (
		token_hash TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_users_org_visibility ON users(visibility, org_visibility)`,

	// user_preferences is created lazily on first read, per PART 34's
	// "Preferences" section: a row exists only once a user has changed
	// something away from the defaults.
	`CREATE TABLE IF NOT EXISTS user_preferences (
		user_id        INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
		show_email     INTEGER NOT NULL DEFAULT 0,
		show_activity  INTEGER NOT NULL DEFAULT 1,
		show_orgs      INTEGER NOT NULL DEFAULT 1,
		searchable     INTEGER NOT NULL DEFAULT 1,
		email_security INTEGER NOT NULL DEFAULT 1,
		email_org      INTEGER NOT NULL DEFAULT 1,
		email_product  INTEGER NOT NULL DEFAULT 0,
		theme          TEXT NOT NULL DEFAULT 'auto',
		font_size      TEXT NOT NULL DEFAULT 'medium',
		reduce_motion  INTEGER NOT NULL DEFAULT 0,
		date_format    TEXT NOT NULL DEFAULT 'iso',
		time_format    TEXT NOT NULL DEFAULT '24h',
		notifications  TEXT NOT NULL DEFAULT '{}',
		updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS user_consents (
		id             INTEGER PRIMARY KEY,
		user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE NO ACTION,
		category       TEXT NOT NULL CHECK (category IN ('preferences', 'analytics')),
		value          INTEGER NOT NULL CHECK (value IN (0, 1)),
		policy_version TEXT NOT NULL,
		source         TEXT NOT NULL CHECK (source IN ('account_update', 'user_import')),
		created_at     INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_user_consents_history ON user_consents(user_id, category, created_at DESC, id DESC)`,

	// user_sessions stores an opaque revocation ID and only the token hash.
	`CREATE TABLE IF NOT EXISTS user_sessions (
		id             TEXT PRIMARY KEY,
		token_hash     TEXT NOT NULL UNIQUE,
		user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		source         TEXT NOT NULL DEFAULT 'local',
		idp_sid        TEXT,
		idp_sub        TEXT,
		ip_address     TEXT NOT NULL DEFAULT '',
		user_agent     TEXT,
		created_at     INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at     INTEGER NOT NULL,
		last_active    INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		two_factor_ok  INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`,

	// password_resets holds single-use password reset tokens, stored hashed
	// so a database read cannot be replayed as a reset.
	`CREATE TABLE IF NOT EXISTS password_resets (
		id         INTEGER PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE,
		used_at    TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`,

	// email_verifications holds single-use email confirmation tokens for either
	// account type. user_id is polymorphic because admins and users use
	// independent ID spaces.
	`CREATE TABLE IF NOT EXISTS email_verifications (
		id          INTEGER PRIMARY KEY,
		user_type   TEXT NOT NULL CHECK (user_type IN ('admin', 'user')),
		user_id     INTEGER NOT NULL,
		email       TEXT NOT NULL,
		purpose     TEXT NOT NULL DEFAULT 'account' CHECK (purpose IN ('account', 'notification')),
		token_hash  TEXT NOT NULL UNIQUE,
		verified_at INTEGER,
		created_at  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at  INTEGER NOT NULL
	)`,

	// totp_secrets is the shared account-scoped TOTP store for admins and users.
	// The encrypted value remains recoverable for challenge verification; only
	// recovery-key hashes are stored in recovery_keys.
	`CREATE TABLE IF NOT EXISTS totp_secrets (
		id                 INTEGER PRIMARY KEY,
		user_type          TEXT NOT NULL CHECK (user_type IN ('admin', 'user')),
		user_id            INTEGER NOT NULL,
		secret             TEXT NOT NULL,
		state              TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
		pending_expires_at INTEGER,
		created_at         INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		last_used          INTEGER
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_account ON totp_secrets(user_type, user_id)`,

	// passkeys holds WebAuthn/FIDO2 credentials. Only public key material is
	// stored; the authenticator keeps the private half.
	`CREATE TABLE IF NOT EXISTS passkeys (
		id             INTEGER PRIMARY KEY,
		user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		credential_id  TEXT NOT NULL UNIQUE,
		public_key     TEXT NOT NULL,
		sign_count     INTEGER NOT NULL DEFAULT 0,
		name           TEXT NOT NULL DEFAULT '',
		transports     TEXT NOT NULL DEFAULT '[]',
		confirmed      INTEGER NOT NULL DEFAULT 0,
		setup_verified INTEGER NOT NULL DEFAULT 0,
		pending_expires_at TIMESTAMP,
		acknowledgement_hash TEXT NOT NULL DEFAULT '',
		recovery_digest TEXT NOT NULL DEFAULT '',
		recovery_codes TEXT NOT NULL DEFAULT '[]',
		created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_used_at   TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id, created_at)`,
	`CREATE TABLE IF NOT EXISTS passkey_challenges (
		user_id          INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
		challenge_id_hash TEXT NOT NULL UNIQUE,
		challenge_id_encrypted TEXT NOT NULL DEFAULT '',
		options_json     TEXT NOT NULL DEFAULT '',
		challenge        TEXT NOT NULL,
		origin           TEXT NOT NULL,
		rp_id            TEXT NOT NULL,
		name             TEXT NOT NULL DEFAULT '',
		created_at       TIMESTAMP NOT NULL,
		expires_at       TIMESTAMP NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS passkey_login_challenges (
		challenge_id_hash TEXT PRIMARY KEY,
		partial_token_hash TEXT NOT NULL UNIQUE,
		user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		session_data      TEXT NOT NULL,
		origin            TEXT NOT NULL,
		rp_id             TEXT NOT NULL,
		created_at        TIMESTAMP NOT NULL,
		expires_at        TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_passkey_login_challenges_user ON passkey_login_challenges(user_id, expires_at)`,
	`CREATE TABLE IF NOT EXISTS webauthn_challenges (
		id           TEXT PRIMARY KEY,
		purpose      TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
		user_type    TEXT CHECK (user_type IN ('admin', 'user')),
		user_id      INTEGER,
		binding      TEXT,
		challenge    TEXT NOT NULL,
		rp_id        TEXT NOT NULL,
		origin       TEXT NOT NULL,
		session_data TEXT NOT NULL,
		expires_at   INTEGER NOT NULL,
		used_at      INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS reauth_proofs (
		id         TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL,
		binding    TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at    INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_reauth_proofs_user ON reauth_proofs(user_id)`,
	`CREATE TABLE IF NOT EXISTS recovery_keys (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		user_type  TEXT NOT NULL CHECK (user_type IN ('admin', 'user')),
		user_id    INTEGER NOT NULL,
		set_id     TEXT NOT NULL,
		key_hash   TEXT NOT NULL UNIQUE,
		state      TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
		used_at    INTEGER,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type, user_id, set_id)`,
	`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
		id_hash         TEXT PRIMARY KEY,
		user_type       TEXT NOT NULL CHECK (user_type IN ('admin', 'user')),
		user_id         INTEGER NOT NULL,
		credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
		credential_id   TEXT NOT NULL,
		set_id          TEXT NOT NULL,
		expires_at      INTEGER NOT NULL,
		used_at         INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_recovery_acknowledgements_expires ON recovery_acknowledgements(expires_at)`,
	`CREATE TABLE IF NOT EXISTS privacy_subjects (
		subject_ref TEXT PRIMARY KEY,
		user_id     INTEGER NOT NULL UNIQUE,
		created_at  INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS privacy_requests (
		id             TEXT PRIMARY KEY,
		kind           TEXT NOT NULL CHECK (kind IN ('export', 'delete')),
		user_id        INTEGER,
		subject_ref    TEXT NOT NULL,
		status         TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'ready', 'completed', 'failed', 'cancelled', 'expired')),
		active_key     TEXT NOT NULL UNIQUE,
		attempts       INTEGER NOT NULL DEFAULT 0,
		claimed_at     INTEGER,
		claimed_by     TEXT,
		error_code     TEXT,
		file_path      TEXT,
		file_size      INTEGER,
		run_after      INTEGER NOT NULL,
		status_hash    TEXT,
		status_expires_at INTEGER,
		status_used_at INTEGER,
		created_at     INTEGER NOT NULL,
		updated_at     INTEGER NOT NULL,
		finished_at    INTEGER
	)`,
	`CREATE TABLE IF NOT EXISTS privacy_cleanup_outbox (
		id           INTEGER PRIMARY KEY,
		request_id   TEXT NOT NULL REFERENCES privacy_requests(id) ON DELETE CASCADE,
		action       TEXT NOT NULL,
		owner_id     TEXT NOT NULL,
		status       TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'completed')),
		attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
		available_at INTEGER NOT NULL,
		claimed_at   INTEGER,
		claimed_by   TEXT NOT NULL DEFAULT '',
		created_at   INTEGER NOT NULL,
		updated_at   INTEGER NOT NULL,
		completed_at INTEGER,
		UNIQUE(request_id, action)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_claim ON privacy_cleanup_outbox(status, available_at, claimed_at)`,

	// trusted_devices remembers a device that has already satisfied the
	// second factor, keyed by a hashed device token.
	`CREATE TABLE IF NOT EXISTS trusted_devices (
		id          INTEGER PRIMARY KEY,
		user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash  TEXT NOT NULL UNIQUE,
		label       TEXT NOT NULL DEFAULT '',
		created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at  TIMESTAMP NOT NULL
	)`,

	// organizations is the PART 35 tenancy boundary and the owner of every
	// zone, key, policy, and DDNS host in redxt. personal marks the org
	// automatically created for a single user.
	`CREATE TABLE IF NOT EXISTS organizations (
		id          INTEGER PRIMARY KEY,
		slug        TEXT NOT NULL UNIQUE,
		name        TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		website     TEXT NOT NULL DEFAULT '',
		location    TEXT NOT NULL DEFAULT '',
		avatar_url  TEXT NOT NULL DEFAULT '',
		avatar_type TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload')),
		visibility  TEXT NOT NULL DEFAULT 'public',
		personal    INTEGER NOT NULL DEFAULT 0,
		owner_id    INTEGER NOT NULL REFERENCES users(id),
		status      TEXT NOT NULL DEFAULT 'active',
		created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS organization_avatars (
		org_id       INTEGER PRIMARY KEY REFERENCES organizations(id) ON DELETE NO ACTION,
		mime_type    TEXT NOT NULL DEFAULT 'image/png' CHECK (mime_type = 'image/png'),
		original_png BLOB NOT NULL,
		size_256     BLOB NOT NULL,
		size_128     BLOB NOT NULL,
		size_64      BLOB NOT NULL,
		size_32      BLOB NOT NULL,
		updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,

	// organization_members maps users to organizations with one of the four
	// IDEA.md org roles: owner, admin, editor, viewer.
	`CREATE TABLE IF NOT EXISTS organization_members (
		org_id     INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		role       TEXT NOT NULL DEFAULT 'viewer',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (org_id, user_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id)`,

	// organization_audit records every membership and settings change, as
	// the IDEA.md threat model requires: "membership changes audited".
	`CREATE TABLE IF NOT EXISTS organization_audit (
		id         INTEGER PRIMARY KEY,
		org_id     INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		event      TEXT NOT NULL,
		actor_type TEXT NOT NULL DEFAULT 'user',
		actor_id   INTEGER,
		target_id  INTEGER,
		details    TEXT NOT NULL DEFAULT '{}',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_org_audit_org ON organization_audit(org_id)`,

	// tokens is the unified credential table from AI.md PART 11. All token
	// owners share this users.db table; only the SHA-256 hash is stored.
	//
	// org_id, zone_id, and capability implement the IDEA.md credential
	// scoping rule: a token is scoped to one organization or narrower —
	// one zone, or one capability such as records:write. A zero zone_id
	// or an empty capability means the token is not narrowed on that
	// axis. role records the authority the token was capped to at
	// issue time and can never exceed the issuer's own role.
	//
	`CREATE TABLE IF NOT EXISTS tokens (
		id           INTEGER PRIMARY KEY,
		owner_type   TEXT NOT NULL,
		owner_id     INTEGER NOT NULL,
		name         TEXT NOT NULL,
		token_hash   TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL,
		token_last4  TEXT NOT NULL DEFAULT '',
		scope        TEXT NOT NULL DEFAULT 'global',
		agent_id     TEXT,
		role         TEXT NOT NULL DEFAULT '',
		org_id       INTEGER NOT NULL DEFAULT 0,
		zone_id      INTEGER NOT NULL DEFAULT 0,
		capability   TEXT NOT NULL DEFAULT '',
		last_used_at TIMESTAMP,
		revoked_at   TIMESTAMP,
		expires_at   TIMESTAMP,
		created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(owner_type, owner_id, name)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash)`,
	`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,

	// api_tokens is the pre-PART-11 table name. It remains only as a migration
	// source so upgrades retain existing credentials while all current reads
	// and writes use the unified tokens table.
	`CREATE TABLE IF NOT EXISTS api_tokens (
		id           INTEGER PRIMARY KEY,
		owner_type   TEXT NOT NULL,
		owner_id     INTEGER NOT NULL,
		name         TEXT NOT NULL DEFAULT '',
		token_hash   TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL DEFAULT '',
		scope        TEXT NOT NULL DEFAULT 'read',
		role         TEXT NOT NULL DEFAULT '',
		org_id       INTEGER NOT NULL DEFAULT 0,
		zone_id      INTEGER NOT NULL DEFAULT 0,
		capability   TEXT NOT NULL DEFAULT '',
		last_used_at TIMESTAMP,
		revoked_at   TIMESTAMP,
		expires_at   TIMESTAMP,
		created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_owner ON api_tokens(owner_type, owner_id)`,

	// invitations backs the invite-default registration mode from IDEA.md.
	// The invite code is stored hashed; the plaintext code exists only in the
	// invitation message.
	// max_uses defaults to a single redemption; zero means unlimited, per
	// the PART 34 invite rules. use_count is the redemption counter that
	// max_uses is compared against.
	`CREATE TABLE IF NOT EXISTS invitations (
		id          INTEGER PRIMARY KEY,
		org_id      INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
		email       TEXT NOT NULL DEFAULT '',
		role        TEXT NOT NULL DEFAULT 'viewer',
		code_hash   TEXT NOT NULL UNIQUE,
		max_uses    INTEGER NOT NULL DEFAULT 1,
		use_count   INTEGER NOT NULL DEFAULT 0,
		invited_by  INTEGER REFERENCES users(id),
		accepted_at TIMESTAMP,
		created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at  TIMESTAMP NOT NULL
	)`,

	// custom_domains stores user- or organization-owned hostnames. org_id
	// remains the serving organization for compatibility with existing rows
	// and organization-scoped routing; owner_type/owner_id are authoritative
	// for ownership and authorization.
	`CREATE TABLE IF NOT EXISTS custom_domains (
		id                  INTEGER PRIMARY KEY,
		owner_type          TEXT NOT NULL DEFAULT 'org',
		owner_id            INTEGER NOT NULL DEFAULT 0,
		org_id              INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		domain              TEXT NOT NULL UNIQUE,
		purpose             TEXT NOT NULL DEFAULT 'ui',
		is_apex             INTEGER NOT NULL DEFAULT 0,
		is_wildcard         INTEGER NOT NULL DEFAULT 0,
		verification_status TEXT NOT NULL DEFAULT 'pending',
		verification_token  TEXT NOT NULL DEFAULT '',
		verification_expires_at TIMESTAMP,
		verified_at         TIMESTAMP,
		last_check_at       TIMESTAMP,
		check_count         INTEGER NOT NULL DEFAULT 0,
		ssl_enabled         INTEGER NOT NULL DEFAULT 0,
		ssl_status          TEXT NOT NULL DEFAULT 'none',
		ssl_challenge       TEXT NOT NULL DEFAULT '',
		ssl_provider        TEXT NOT NULL DEFAULT '',
		ssl_credentials     TEXT NOT NULL DEFAULT '',
		ssl_cert_pem        TEXT NOT NULL DEFAULT '',
		ssl_key_pem         TEXT NOT NULL DEFAULT '',
		ssl_issued_at       TIMESTAMP,
		ssl_expires_at      TIMESTAMP,
		ssl_last_error      TEXT NOT NULL DEFAULT '',
		status              TEXT NOT NULL DEFAULT 'pending',
		suspended_reason    TEXT NOT NULL DEFAULT '',
		created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_org ON custom_domains(org_id)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON custom_domains(owner_type, owner_id)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_status ON custom_domains(status)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_ssl_expires ON custom_domains(ssl_expires_at)`,

	// custom_domain_audit records every state change of a custom domain.
	`CREATE TABLE IF NOT EXISTS custom_domain_audit (
		id         INTEGER PRIMARY KEY,
		domain_id  INTEGER NOT NULL REFERENCES custom_domains(id) ON DELETE CASCADE,
		event      TEXT NOT NULL,
		actor_type TEXT NOT NULL DEFAULT 'user',
		actor_id   INTEGER,
		details    TEXT NOT NULL DEFAULT '{}',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_domain_audit_domain ON custom_domain_audit(domain_id)`,
	// custom_domain_audit_history preserves the current PART 36 snapshot and
	// NO ACTION semantics while the older cascade table remains for additive
	// compatibility with already-created users databases.
	`CREATE TABLE IF NOT EXISTS custom_domain_audit_history (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		legacy_id  INTEGER UNIQUE,
		domain_id  INTEGER REFERENCES custom_domains(id) ON DELETE NO ACTION,
		domain_name TEXT NOT NULL,
		action     TEXT NOT NULL,
		actor_type TEXT NOT NULL,
		actor_id   INTEGER,
		details    TEXT NOT NULL DEFAULT '{}',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_domain_audit_history_domain ON custom_domain_audit_history(domain_id)`,
}

// usersCoreUpdates holds the additive users.db schema changes.
var usersCoreUpdates = []string{
	`ALTER TABLE partial_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE partial_sessions ADD COLUMN idp_sid TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE partial_sessions ADD COLUMN idp_sub TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE user_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_source ON user_sessions(source)`,
	`ALTER TABLE user_sessions ADD COLUMN idp_sid TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE user_sessions ADD COLUMN idp_sub TEXT NOT NULL DEFAULT ''`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(source, idp_sid, idp_sub)`,
	`ALTER TABLE privacy_requests ADD COLUMN subject_ref TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE privacy_requests ADD COLUMN active_key TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE privacy_requests ADD COLUMN run_after INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE privacy_requests ADD COLUMN file_path TEXT DEFAULT NULL`,
	`ALTER TABLE privacy_requests ADD COLUMN file_size INTEGER DEFAULT NULL`,
	`ALTER TABLE privacy_requests ADD COLUMN status_hash TEXT DEFAULT NULL`,
	`ALTER TABLE privacy_requests ADD COLUMN status_expires_at INTEGER DEFAULT NULL`,
	`ALTER TABLE privacy_requests ADD COLUMN status_used_at INTEGER DEFAULT NULL`,
	`ALTER TABLE privacy_requests ADD COLUMN finished_at INTEGER DEFAULT NULL`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_user ON privacy_requests(user_id, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_claim ON privacy_requests(status, run_after)`,
	`ALTER TABLE user_preferences ADD COLUMN notifications TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE admin_preferences ADD COLUMN notifications TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE admin_setup_state ADD COLUMN two_factor_required INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admins ADD COLUMN pgp_public_key TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admins ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE admins ADD COLUMN notification_email TEXT DEFAULT NULL`,
	`ALTER TABLE admins ADD COLUMN notification_email_verified INTEGER NOT NULL DEFAULT 1`,
	// AI.md PART 34 — stable external identities must not depend on a mutable
	// username or email address. Empty external_id preserves local accounts.
	`ALTER TABLE admins ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE admins ADD COLUMN external_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admins ADD COLUMN groups TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE admins ADD COLUMN last_sync TIMESTAMP DEFAULT NULL`,
	`UPDATE admins SET source = 'setup_pending' WHERE disabled = 1 AND source = 'local' AND id = (
		SELECT admin_id FROM admin_setup_state WHERE id = 1 AND setup_complete = 0 AND account_done = 1
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_external_identity ON admins(source, external_id) WHERE source <> 'local' AND external_id <> ''`,
	`ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE users ADD COLUMN external_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN groups TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE users ADD COLUMN last_sync TIMESTAMP DEFAULT NULL`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_external_identity ON users(source, external_id) WHERE source <> 'local' AND external_id <> ''`,
	// AI.md PART 11 — account lockout state introduced 2026-11-27.
	`ALTER TABLE admins ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admins ADD COLUMN locked_until TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE admins ADD COLUMN permanent_locked INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admins ADD COLUMN password_changed_at TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE users ADD COLUMN permanent_locked INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE users ADD COLUMN must_change_pw INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active'`,
	`ALTER TABLE custom_domains ADD COLUMN verification_expires_at TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE custom_domains ADD COLUMN owner_type TEXT NOT NULL DEFAULT 'org'`,
	`ALTER TABLE custom_domains ADD COLUMN owner_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE custom_domains ADD COLUMN ssl_provider TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE custom_domains ADD COLUMN ssl_credentials TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE custom_domains ADD COLUMN ssl_cert_pem TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE custom_domains ADD COLUMN ssl_key_pem TEXT NOT NULL DEFAULT ''`,
	`UPDATE custom_domains SET ssl_status = 'active' WHERE ssl_status = 'issued'`,
	`UPDATE custom_domains SET ssl_status = 'error' WHERE ssl_status = 'failed'`,
	`UPDATE custom_domains SET owner_id = org_id WHERE owner_type = 'org' AND owner_id = 0`,
	`INSERT INTO custom_domain_audit_history (legacy_id, domain_id, domain_name, action, actor_type, actor_id, details, created_at)
	 SELECT a.id, a.domain_id, COALESCE(d.domain, 'deleted-domain-' || CAST(a.id AS TEXT)), a.event, a.actor_type, a.actor_id, a.details, a.created_at
	 FROM custom_domain_audit a LEFT JOIN custom_domains d ON d.id = a.domain_id
	 WHERE NOT EXISTS (SELECT 1 FROM custom_domain_audit_history h WHERE h.legacy_id = a.id)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON custom_domains(owner_type, owner_id)`,
	`ALTER TABLE users ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload'))`,
	`ALTER TABLE organizations ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload'))`,
	`ALTER TABLE tokens ADD COLUMN token_last4 TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkeys ADD COLUMN acknowledgement_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkeys ADD COLUMN recovery_digest TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkeys ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE admin_passkeys ADD COLUMN public_id TEXT NOT NULL DEFAULT ''`,
	`UPDATE admin_passkeys SET public_id = lower(printf('%08x-0000-4000-8000-%012x', admin_id, id)) WHERE public_id = ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_passkeys_public_id ON admin_passkeys(public_id)`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN challenge_id_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN challenge_id_encrypted TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN options_json TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE passkey_challenges ADD COLUMN challenge_id_encrypted TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE passkey_challenges ADD COLUMN options_json TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN session_data TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN origin TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN rp_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN purpose TEXT NOT NULL DEFAULT 'registration'`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN partial_token_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE passkeys ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE passkeys ADD COLUMN setup_verified INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE passkeys ADD COLUMN pending_expires_at TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE passkeys ADD COLUMN acknowledgement_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE passkeys ADD COLUMN recovery_digest TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE passkeys ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]'`,
	// Copy credentials from the old table name without replacing or deleting
	// any token already present in the unified table.
	`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix,
		scope, role, org_id, zone_id, capability, last_used_at, revoked_at,
		expires_at, created_at)
	 SELECT old.owner_type, old.owner_id, old.name, old.token_hash,
		old.token_prefix, old.scope, old.role, old.org_id, old.zone_id,
		old.capability, old.last_used_at, old.revoked_at, old.expires_at,
		old.created_at
	 FROM api_tokens AS old
	 WHERE old.revoked_at IS NULL
	   AND NOT EXISTS (
		SELECT 1 FROM tokens AS new_token
		WHERE new_token.token_hash = old.token_hash
		   OR (new_token.owner_type = old.owner_type
		       AND new_token.owner_id = old.owner_id
		       AND new_token.name = old.name)
	   )
	   AND NOT EXISTS (
		SELECT 1 FROM api_tokens AS earlier
		WHERE earlier.owner_type = old.owner_type
		  AND earlier.owner_id = old.owner_id
		  AND earlier.name = old.name
		  AND earlier.id < old.id
	   )`,
	// Mark copied legacy rows as retired so a later token deletion in the
	// unified table cannot cause this migration to recreate the credential.
	`UPDATE api_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE revoked_at IS NULL`,
}
