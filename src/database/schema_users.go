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
		password_hash  TEXT NOT NULL,
		must_change_pw INTEGER NOT NULL DEFAULT 0,
		disabled       INTEGER NOT NULL DEFAULT 0,
		failed_logins  INTEGER NOT NULL DEFAULT 0,
		locked_until   TIMESTAMP,
		permanent_locked INTEGER NOT NULL DEFAULT 0,
		last_login_at  TIMESTAMP,
		created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,

	// admin_sessions holds the Server Admin web sessions (PART 17). It lives
	// alongside admins in users.db rather than in server.db, since a session
	// cannot outlive the account it authenticates and the two are always
	// read together. The session id is stored hashed for the same reason
	// tokens are: a database read must not yield a usable credential.
	`CREATE TABLE IF NOT EXISTS admin_sessions (
		id              INTEGER PRIMARY KEY,
		session_hash    TEXT NOT NULL UNIQUE,
		admin_id        INTEGER NOT NULL,
		ip_address      TEXT NOT NULL DEFAULT '',
		user_agent      TEXT NOT NULL DEFAULT '',
		two_factor_ok   INTEGER NOT NULL DEFAULT 0,
		created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_active_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at      TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,
	// partial_sessions hold only the hash of the short-lived credential used
	// between password authentication and completion of a second factor. The
	// account type is explicit because admins and users have separate tables.
	`CREATE TABLE IF NOT EXISTS partial_sessions (
		token_hash   TEXT PRIMARY KEY,
		account_type TEXT NOT NULL CHECK(account_type IN ('admin', 'user')),
		account_id   INTEGER NOT NULL,
		ip_address   TEXT NOT NULL DEFAULT '',
		user_agent   TEXT NOT NULL DEFAULT '',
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
		date_format    TEXT NOT NULL DEFAULT 'YYYY-MM-DD',
		time_format    TEXT NOT NULL DEFAULT '24h',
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
	// Admin second factors are stored separately from Regular User credentials.
	// TOTP seeds are encrypted with the server encryption key; recovery codes
	// are stored only as hashes and remain unusable until acknowledged.
	`CREATE TABLE IF NOT EXISTS admin_totp_secrets (
		admin_id          INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
		secret_encrypted TEXT NOT NULL,
		key_version      INTEGER NOT NULL DEFAULT 1,
		confirmed        INTEGER NOT NULL DEFAULT 0,
		setup_verified   INTEGER NOT NULL DEFAULT 0,
		pending_expires_at TIMESTAMP,
		created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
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
		session_data      TEXT NOT NULL DEFAULT '',
		origin            TEXT NOT NULL DEFAULT '',
		rp_id             TEXT NOT NULL DEFAULT '',
		name              TEXT NOT NULL DEFAULT '',
		purpose           TEXT NOT NULL DEFAULT 'registration',
		partial_token_hash TEXT NOT NULL DEFAULT '',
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
		failed_logins      INTEGER NOT NULL DEFAULT 0,
		locked_until       TIMESTAMP,
		password_changed_at TIMESTAMP,
		must_change_pw     INTEGER NOT NULL DEFAULT 0,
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
		id         INTEGER PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		hash       TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_password_history_user_created ON password_history(user_id, created_at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`,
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

	// user_sessions holds the end-user web sessions, storing only the hash of
	// the session identifier.
	`CREATE TABLE IF NOT EXISTS user_sessions (
		id             INTEGER PRIMARY KEY,
		session_hash   TEXT NOT NULL UNIQUE,
		user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		ip_address     TEXT NOT NULL DEFAULT '',
		user_agent     TEXT NOT NULL DEFAULT '',
		two_factor_ok  INTEGER NOT NULL DEFAULT 0,
		created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at     TIMESTAMP NOT NULL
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

	// email_verifications holds single-use email confirmation tokens, stored
	// hashed for the same reason.
	`CREATE TABLE IF NOT EXISTS email_verifications (
		id         INTEGER PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		email      TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		used_at    TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`,

	// totp_secrets holds the TOTP second factor.
	//
	// SECURITY: secret_encrypted is the AES-256-GCM ciphertext of the TOTP
	// secret under server.security.encryption_key, never the plaintext
	// secret and never a hash. A hash is not an option here because the
	// server must recover the secret to compute the expected code.
	// key_version records which encryption key generation produced the
	// ciphertext so a key rotation can still decrypt during its grace window.
	//
	// recovery_codes holds the hashes of the one-time recovery codes; those
	// are verification-only, so hashing suffices and encryption is not used.
	`CREATE TABLE IF NOT EXISTS totp_secrets (
		user_id          INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
		secret_encrypted TEXT NOT NULL,
		key_version      INTEGER NOT NULL DEFAULT 1,
		confirmed        INTEGER NOT NULL DEFAULT 0,
		setup_verified   INTEGER NOT NULL DEFAULT 0,
		pending_expires_at TIMESTAMP,
		acknowledgement_hash TEXT NOT NULL DEFAULT '',
		recovery_codes   TEXT NOT NULL DEFAULT '[]',
		created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,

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
	`CREATE TABLE IF NOT EXISTS privacy_requests (
		id                         TEXT PRIMARY KEY,
		user_id                    INTEGER REFERENCES users(id) ON DELETE NO ACTION,
		subject_id                 TEXT NOT NULL,
		kind                       TEXT NOT NULL CHECK (kind IN ('export', 'delete')),
		status                     TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'ready', 'failed', 'completed', 'cancelled', 'expired')),
		created_at                 INTEGER NOT NULL,
		updated_at                 INTEGER NOT NULL,
		available_at               INTEGER NOT NULL,
		claimed_at                 INTEGER,
		claimed_by                 TEXT NOT NULL DEFAULT '',
		attempts                   INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
		error_code                 TEXT NOT NULL DEFAULT '',
		export_path                TEXT NOT NULL DEFAULT '',
		export_size                INTEGER NOT NULL DEFAULT 0 CHECK (export_size >= 0),
		ready_at                   INTEGER,
		terminal_at                INTEGER,
		status_capability_hash     TEXT NOT NULL DEFAULT '',
		status_capability_expires_at INTEGER,
		status_capability_used_at  INTEGER
	)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_user_kind ON privacy_requests(user_id, kind, status)`,
	`CREATE INDEX IF NOT EXISTS idx_privacy_requests_queue ON privacy_requests(status, available_at, created_at)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_privacy_requests_active_user_kind ON privacy_requests(user_id, kind) WHERE user_id IS NOT NULL AND status IN ('queued', 'processing')`,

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

	// custom_domains holds the PART 36 org-owned hostnames used for DDNS
	// signup, the redirector, parking pages, and the data gateways.
	// verification_token is the TXT challenge value proving control.
	// A domain is owned by an organization rather than by the
	// owner_type/owner_id pair PART 36 sketches, because IDEA.md is
	// narrower than the spec here: in redxt every zone, policy, key, and
	// DDNS host belongs to an organization, and every user has a
	// personal organization, so org_id expresses both cases with one
	// foreign key that the database can actually enforce.
	//
	// verification_status must reach "verified" before status may become
	// "active": PART 36 never activates an unverified domain.
	`CREATE TABLE IF NOT EXISTS custom_domains (
		id                  INTEGER PRIMARY KEY,
		org_id              INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		domain              TEXT NOT NULL UNIQUE,
		purpose             TEXT NOT NULL DEFAULT 'ui',
		is_apex             INTEGER NOT NULL DEFAULT 0,
		is_wildcard         INTEGER NOT NULL DEFAULT 0,
		verification_status TEXT NOT NULL DEFAULT 'pending',
		verification_token  TEXT NOT NULL DEFAULT '',
		verified_at         TIMESTAMP,
		last_check_at       TIMESTAMP,
		check_count         INTEGER NOT NULL DEFAULT 0,
		ssl_enabled         INTEGER NOT NULL DEFAULT 0,
		ssl_status          TEXT NOT NULL DEFAULT 'none',
		ssl_challenge       TEXT NOT NULL DEFAULT '',
		ssl_issued_at       TIMESTAMP,
		ssl_expires_at      TIMESTAMP,
		ssl_last_error      TEXT NOT NULL DEFAULT '',
		status              TEXT NOT NULL DEFAULT 'pending',
		suspended_reason    TEXT NOT NULL DEFAULT '',
		created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_org ON custom_domains(org_id)`,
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
}

// usersCoreUpdates holds the additive users.db schema changes.
var usersCoreUpdates = []string{
	`ALTER TABLE admins ADD COLUMN pgp_public_key TEXT NOT NULL DEFAULT ''`,
	// AI.md PART 11 — account lockout state introduced 2026-11-27.
	`ALTER TABLE admins ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admins ADD COLUMN locked_until TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE admins ADD COLUMN permanent_locked INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN permanent_locked INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE users ADD COLUMN must_change_pw INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload'))`,
	`ALTER TABLE organizations ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload'))`,
	`ALTER TABLE tokens ADD COLUMN token_last4 TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_totp_secrets ADD COLUMN setup_verified INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE admin_passkeys ADD COLUMN acknowledgement_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkeys ADD COLUMN recovery_digest TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkeys ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE admin_passkeys ADD COLUMN public_id TEXT NOT NULL DEFAULT ''`,
	`UPDATE admin_passkeys SET public_id = lower(printf('%08x-0000-4000-8000-%012x', admin_id, id)) WHERE public_id = ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_passkeys_public_id ON admin_passkeys(public_id)`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN challenge_id_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN session_data TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN origin TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN rp_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN purpose TEXT NOT NULL DEFAULT 'registration'`,
	`ALTER TABLE admin_passkey_challenges ADD COLUMN partial_token_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE totp_secrets ADD COLUMN setup_verified INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE totp_secrets ADD COLUMN pending_expires_at TIMESTAMP DEFAULT NULL`,
	`ALTER TABLE totp_secrets ADD COLUMN acknowledgement_hash TEXT NOT NULL DEFAULT ''`,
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
