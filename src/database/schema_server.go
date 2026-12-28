package database

import "slices"

// serverTables is the full server.db object list: the core server state from
// PART 5, PART 10, PART 11, and PART 12, followed by the instance-wide DNS
// policy objects from IDEA.md.
var serverTables = slices.Concat(serverCoreTables, serverDNSTables, serverPXETables)

// serverUpdates is the full server.db additive update list.
//
// PART 10 rules for anything added here: every statement must be idempotent,
// every added column must carry a DEFAULT or be nullable, nothing is ever
// renamed or dropped, and a comment above each entry names the version that
// introduced it.
var serverUpdates = slices.Concat(serverCoreUpdates, serverDNSUpdates, serverPXEUpdates)

// serverCoreTables holds server and instance state. Per the PART 5 "Full
// Database Schema Summary" rule, everything that describes the running server
// rather than a user's data lives here.
var serverCoreTables = []string{
	// PART 13: public health request totals persist across restarts; the
	// hourly table keeps the bounded rolling window used by requests_24h.
	`CREATE TABLE IF NOT EXISTS health_request_totals (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		requests_total INTEGER NOT NULL DEFAULT 0 CHECK (requests_total >= 0)
	)`,
	`INSERT INTO health_request_totals (id, requests_total)
	 SELECT 1, 0 WHERE NOT EXISTS (SELECT 1 FROM health_request_totals WHERE id = 1)`,
	`CREATE TABLE IF NOT EXISTS health_request_buckets (
		hour INTEGER PRIMARY KEY,
		requests INTEGER NOT NULL DEFAULT 0 CHECK (requests >= 0)
	)`,

	// app_secrets holds the project-level cryptographic secrets from PART 11
	// "Cryptographic Keys": installation_secret, cookie_signing_key, and
	// csrf_token_secret. Values are base64-encoded 32-byte secrets and are
	// never returned by any API, never logged, and never rendered in the
	// admin UI beyond a fingerprint.
	//
	// Rotation is add-only: a rotation inserts the next version and sets the
	// previous version's expires_at to the end of its grace window. Old rows
	// are never deleted inside that window, so an in-flight HMAC signed with
	// the previous version still validates.
	//
	// revoked_for_node records a node that was removed from the cluster while
	// this version was current, so an audit can see a removal that happened
	// mid-rotation (PART 10 "Removed-Node Local Cleanup").
	`CREATE TABLE IF NOT EXISTS app_secrets (
		name             TEXT NOT NULL,
		version          INTEGER NOT NULL DEFAULT 1,
		value            TEXT NOT NULL,
		created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at       TIMESTAMP,
		revoked_for_node TEXT,
		PRIMARY KEY (name, version)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_app_secrets_name ON app_secrets(name, version DESC)`,
	// app_secret_revocations records the exact shared secret versions a removed node had loaded.
	`CREATE TABLE IF NOT EXISTS app_secret_revocations (
		name       TEXT NOT NULL,
		version    INTEGER NOT NULL,
		node_id    TEXT NOT NULL,
		revoked_at TIMESTAMP NOT NULL,
		PRIMARY KEY (name, version, node_id)
	)`,
	// Server Admin web sessions are server state; authentication tables remain
	// in users.db while these hashed, short-lived credentials live in server.db.
	`CREATE TABLE IF NOT EXISTS admin_sessions (
		id              INTEGER PRIMARY KEY,
		session_hash    TEXT NOT NULL UNIQUE,
		admin_id        INTEGER NOT NULL,
		ip_address      TEXT NOT NULL DEFAULT '',
		user_agent      TEXT NOT NULL DEFAULT '',
		two_factor_ok   INTEGER NOT NULL DEFAULT 0,
		source          TEXT NOT NULL DEFAULT 'local',
		idp_sid         TEXT NOT NULL DEFAULT '',
		idp_sub         TEXT NOT NULL DEFAULT '',
		created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_active_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at      TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS external_auth_transactions (
		state_hash TEXT PRIMARY KEY,
		kind TEXT NOT NULL,
		provider TEXT NOT NULL,
		nonce TEXT NOT NULL,
		code_verifier TEXT NOT NULL,
		request_hash TEXT NOT NULL DEFAULT '',
		api_status TEXT NOT NULL DEFAULT '',
		api_result TEXT NOT NULL DEFAULT '',
		api_code_hash TEXT NOT NULL DEFAULT '',
		state_used INTEGER NOT NULL DEFAULT 0,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_transactions_expires ON external_auth_transactions(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_transactions_request ON external_auth_transactions(request_hash)`,
	`CREATE TABLE IF NOT EXISTS external_auth_assertion_replays (
		assertion_hash TEXT PRIMARY KEY,
		provider TEXT NOT NULL,
		expires_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_assertion_replays_expires ON external_auth_assertion_replays(expires_at)`,
	`CREATE TABLE IF NOT EXISTS external_auth_pending (
		preauth_hash TEXT PRIMARY KEY,
		payload TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_pending_expires ON external_auth_pending(expires_at)`,
	// PART 17 Token Fields keeps short-lived encrypted disclosures available to
	// the creating account across cluster nodes until their one-time page read.
	`CREATE TABLE IF NOT EXISTS delivery_views (
		id_hash    TEXT PRIMARY KEY,
		owner_type TEXT NOT NULL,
		owner_id   INTEGER NOT NULL,
		value_enc  TEXT NOT NULL,
		page_path  TEXT NOT NULL,
		expires_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_delivery_views_expires ON delivery_views(expires_at)`,

	// Restore reauthentication is a one-time server-state marker. The proof
	// token itself is kept in app_secrets and consumed independently.
	`CREATE TABLE IF NOT EXISTS restore_reauth_state (
		id         INTEGER PRIMARY KEY CHECK (id = 1),
		pending    INTEGER NOT NULL DEFAULT 0,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	// PART 17 API-managed allowlist entries retain their administrator and creation time.
	`CREATE TABLE IF NOT EXISTS allowlist_entries (
		cidr        TEXT PRIMARY KEY,
		description TEXT NOT NULL DEFAULT '(no description)',
		added_by    TEXT NOT NULL,
		added_at    TIMESTAMP NOT NULL
	)`,

	// cluster_nodes is the heartbeat table from PART 10 "Cluster Heartbeat &
	// Failure Handling". Every node upserts its row every 30 seconds; every
	// node reads the table to derive membership and elect the primary.
	//
	// The *_version columns let the primary detect secret-version drift: a
	// node reporting a version below the cluster's current version is told to
	// re-read, and is marked stale once the drift exceeds the rotation grace
	// window.
	`CREATE TABLE IF NOT EXISTS cluster_nodes (
		node_id                                TEXT PRIMARY KEY,
		display_name                           TEXT NOT NULL DEFAULT '',
		hostname                               TEXT NOT NULL DEFAULT '',
		address                                TEXT NOT NULL DEFAULT '',
		public_url                             TEXT NOT NULL DEFAULT '',
		app_version                            TEXT NOT NULL DEFAULT '',
		commit_hash                            TEXT NOT NULL DEFAULT '',
		installation_secret_version            INTEGER NOT NULL DEFAULT 0,
		server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0,
		cookie_signing_key_version             INTEGER NOT NULL DEFAULT 0,
		csrf_token_secret_version              INTEGER NOT NULL DEFAULT 0,
		learned_origins_version                INTEGER NOT NULL DEFAULT 0,
		uptime_seconds                         INTEGER NOT NULL DEFAULT 0,
		system_info                            TEXT NOT NULL DEFAULT '{}',
		database_info                          TEXT NOT NULL DEFAULT '{}',
		tor_info                               TEXT NOT NULL DEFAULT '{}',
		telemetry_at                           TIMESTAMP,
		state                                  TEXT NOT NULL DEFAULT 'healthy',
		last_seen                              TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		joined_at                              TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_cluster_nodes_last_seen ON cluster_nodes(last_seen)`,
	// cluster_join_tokens stores only the hash of each short-lived, one-use
	// enrollment token. The hostname binding is checked before atomic consume.
	`CREATE TABLE IF NOT EXISTS cluster_join_tokens (
		id           TEXT PRIMARY KEY,
		token_hash   TEXT NOT NULL UNIQUE,
		hostname     TEXT NOT NULL,
		label        TEXT NOT NULL DEFAULT '',
		created_by   TEXT NOT NULL DEFAULT '',
		created_on   TEXT NOT NULL DEFAULT '',
		created_at   TIMESTAMP NOT NULL,
		expires_at   TIMESTAMP NOT NULL,
		used_at      TIMESTAMP,
		used_by      TEXT,
		lockout_until TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_cluster_join_tokens_expiry ON cluster_join_tokens(expires_at, used_at)`,

	// cluster_locks is the sentinel table behind the PART 10 anti-split-brain
	// advisory lock. On SQLite a rotation takes a BEGIN IMMEDIATE transaction
	// and writes the sentinel row; PostgreSQL uses pg_try_advisory_xact_lock
	// against the same logical name.
	`CREATE TABLE IF NOT EXISTS cluster_locks (
		name       TEXT PRIMARY KEY,
		holder     TEXT NOT NULL DEFAULT '',
		acquired_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP
	)`,

	// learned_origins records normalized hosts and schemes observed only from
	// trusted reverse proxies, as required by PART 8 and PART 12.
	`CREATE TABLE IF NOT EXISTS learned_origins (
		host        TEXT PRIMARY KEY,
		scheme      TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https')),
		first_seen  INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		observed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		source      TEXT NOT NULL DEFAULT 'trusted_proxy'
	)`,
	`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
	// trusted_proxy_scheme stores the last valid scheme reported by a trusted
	// reverse proxy. The singleton is shared by cluster nodes using a remote DB.
	`CREATE TABLE IF NOT EXISTS srv_trusted_proxy_scheme (
		id          INTEGER PRIMARY KEY CHECK (id = 1),
		scheme      TEXT NOT NULL DEFAULT '',
		observed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,

	// rate_limits holds the per-identifier sliding-window counters. The
	// identifier is an IP, a login name, or an API token fingerprint; bucket
	// names the rule class (read, write, health, login, ...). Shared through
	// the database so a cluster enforces one budget rather than one per node.
	`CREATE TABLE IF NOT EXISTS rate_limits (
		identifier   TEXT NOT NULL,
		bucket       TEXT NOT NULL,
		window_start TIMESTAMP NOT NULL,
		count        INTEGER NOT NULL DEFAULT 0,
		updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (identifier, bucket, window_start)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,

	// ip_blocks holds the temporary and permanent client blocks produced by
	// repeated rate-limit violations, failed logins, and manual admin action.
	// expires_at NULL means the block is permanent until lifted.
	`CREATE TABLE IF NOT EXISTS ip_blocks (
		id         INTEGER PRIMARY KEY,
		cidr       TEXT NOT NULL UNIQUE,
		reason     TEXT NOT NULL DEFAULT '',
		source     TEXT NOT NULL DEFAULT 'auto',
		block_type TEXT NOT NULL DEFAULT 'temporary',
		offense_count INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_ip_blocks_expires ON ip_blocks(expires_at)`,
	`CREATE TABLE IF NOT EXISTS ip_block_history (
		id             INTEGER PRIMARY KEY,
		cidr           TEXT NOT NULL,
		reason         TEXT NOT NULL DEFAULT '',
		source         TEXT NOT NULL DEFAULT 'auto',
		block_type     TEXT NOT NULL DEFAULT 'temporary',
		offense_count  INTEGER NOT NULL DEFAULT 0,
		created_by     TEXT NOT NULL DEFAULT '',
		created_at     TIMESTAMP NOT NULL,
		expires_at     TIMESTAMP,
		released_at    TIMESTAMP,
		released_by    TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_ip_block_history_created ON ip_block_history(created_at)`,

	// failed_login_attempts keeps the short rolling windows required by PART 11.
	// Account identifiers are SHA-256 digests; unfinished requests are deleted.
	`CREATE TABLE IF NOT EXISTS failed_login_attempts (
		id              TEXT PRIMARY KEY,
		ip_address      TEXT NOT NULL,
		identifier_hash TEXT NOT NULL DEFAULT '',
		created_at      TIMESTAMP NOT NULL,
		failed_at       TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_failed_login_ip_time ON failed_login_attempts(ip_address, failed_at)`,
	`CREATE INDEX IF NOT EXISTS idx_failed_login_identifier_time ON failed_login_attempts(identifier_hash, failed_at)`,
	`CREATE TABLE IF NOT EXISTS login_throttles (
		ip_address TEXT PRIMARY KEY,
		expires_at TIMESTAMP NOT NULL,
		updated_at TIMESTAMP NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS login_detection_events (
		id             TEXT PRIMARY KEY,
		ip_address     TEXT NOT NULL,
		detection_type TEXT NOT NULL,
		detected_at    TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_login_detection_events_time ON login_detection_events(detected_at)`,

	// audit_log is the append-only record of admin actions, configuration
	// changes, and security events. It is written, never updated and never
	// deleted by application code; retention is enforced by an explicit
	// operator-run purge, not by the schema.
	`CREATE TABLE IF NOT EXISTS audit_log (
		id          INTEGER PRIMARY KEY,
		event       TEXT NOT NULL,
		actor_type  TEXT NOT NULL DEFAULT '',
		actor_id    TEXT NOT NULL DEFAULT '',
		target_type TEXT NOT NULL DEFAULT '',
		target_id   TEXT NOT NULL DEFAULT '',
		org_id      INTEGER,
		node_id     TEXT NOT NULL DEFAULT '',
		ip_address  TEXT NOT NULL DEFAULT '',
		details     TEXT NOT NULL DEFAULT '{}',
		created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_log_event ON audit_log(event, created_at)`,

	// scheduler_tasks holds the scheduled task definitions. Only the primary
	// node runs them, per PART 10 "What Primary Node Handles".
	`CREATE TABLE IF NOT EXISTS scheduler_tasks (
		name        TEXT PRIMARY KEY,
		schedule    TEXT NOT NULL,
		enabled     INTEGER NOT NULL DEFAULT 1,
		last_run_at TIMESTAMP,
		next_run_at TIMESTAMP,
		updated_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,

	// scheduler_history records each execution: when it ran, on which node,
	// how long it took, and whether it succeeded.
	`CREATE TABLE IF NOT EXISTS scheduler_history (
		id          INTEGER PRIMARY KEY,
		task_name   TEXT NOT NULL,
		node_id     TEXT NOT NULL DEFAULT '',
		status      TEXT NOT NULL DEFAULT 'ok',
		message     TEXT NOT NULL DEFAULT '',
		duration_ms INTEGER NOT NULL DEFAULT 0,
		started_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		finished_at TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_name, started_at)`,

	// update_check_state is the singleton result of the last successful PART 23
	// manual or scheduled release check. Failed attempts leave this row intact.
	`CREATE TABLE IF NOT EXISTS update_check_state (
		id              TEXT PRIMARY KEY CHECK (id = 'server'),
		branch          TEXT NOT NULL,
		current_version TEXT NOT NULL,
		latest_version  TEXT NOT NULL,
		available       INTEGER NOT NULL CHECK (available IN (0, 1)),
		checked_at      TIMESTAMP NOT NULL
	)`,

	// backups holds snapshot metadata: where the snapshot went, how large it
	// is, and its checksum. Backup contents are encrypted client-side before
	// upload, so no key material is recorded here.
	`CREATE TABLE IF NOT EXISTS backups (
		id           INTEGER PRIMARY KEY,
		filename     TEXT NOT NULL,
		destination  TEXT NOT NULL DEFAULT 'local',
		size_bytes   INTEGER NOT NULL DEFAULT 0,
		checksum     TEXT NOT NULL DEFAULT '',
		encrypted    INTEGER NOT NULL DEFAULT 1,
		status       TEXT NOT NULL DEFAULT 'complete',
		created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,

	// notification_channels holds the configured outbound notification
	// transports. credentials holds the channel secret encrypted with
	// server.security.encryption_key; it is never stored in plaintext and
	// never returned by an API.
	`CREATE TABLE IF NOT EXISTS notification_channels (
		id            INTEGER PRIMARY KEY,
		name          TEXT NOT NULL UNIQUE,
		type          TEXT NOT NULL,
		target        TEXT NOT NULL DEFAULT '',
		credentials   TEXT NOT NULL DEFAULT '',
		events        TEXT NOT NULL DEFAULT '[]',
		enabled       INTEGER NOT NULL DEFAULT 1,
		created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE TABLE IF NOT EXISTS outbound_webhook_deliveries (
		id              TEXT PRIMARY KEY,
		role            TEXT NOT NULL,
		transport       TEXT NOT NULL,
		payload         TEXT NOT NULL,
		attempt_count   INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		last_attempt_at INTEGER,
		last_status     INTEGER,
		claim_until     INTEGER NOT NULL DEFAULT 0,
		created_at      INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_outbound_webhook_due ON outbound_webhook_deliveries(next_attempt_at, claim_until, created_at)`,

	// Security reports contain only ciphertext and public triage metadata. The
	// researcher identity is separately encrypted under the server AES key.
	`CREATE TABLE IF NOT EXISTS security_reports (
		tracking_id TEXT PRIMARY KEY,
		id_window INTEGER NOT NULL,
		severity TEXT NOT NULL,
		component TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'received',
		body_enc BLOB NOT NULL,
		body_alg TEXT NOT NULL,
		contact_enc BLOB,
		credit_pref TEXT NOT NULL DEFAULT 'no',
		credit_name TEXT,
		researcher_comment TEXT NOT NULL DEFAULT '',
		disclosure_date DATE,
		cve_requested INTEGER NOT NULL DEFAULT 0,
		token_hash TEXT NOT NULL,
		token_last_used DATE,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		closed_at TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
	`CREATE TABLE IF NOT EXISTS security_thanks (
		tracking_id TEXT PRIMARY KEY,
		credit TEXT NOT NULL,
		severity TEXT NOT NULL,
		disclosed_on DATE NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS security_thanks_visibility (
		tracking_id TEXT PRIMARY KEY,
		visible INTEGER NOT NULL DEFAULT 1,
		credit_override TEXT,
		sort_order INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS security_keypair (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		fingerprint TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		last_rotated_at TIMESTAMP,
		revoked INTEGER NOT NULL DEFAULT 0
	)`,
	// PART 11 persists sensitive CLI action attempts so limits survive restarts.
	`CREATE TABLE IF NOT EXISTS security_sensitive_attempts (
		id INTEGER PRIMARY KEY,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		attempted_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_sensitive_attempts_actor_action ON security_sensitive_attempts(actor, action, attempted_at)`,
	`CREATE TABLE IF NOT EXISTS captcha_challenges (
		id TEXT PRIMARY KEY,
		answer_hash TEXT NOT NULL,
		expires_at TIMESTAMP NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
}

// serverCoreUpdates holds the additive server.db schema changes.
var serverCoreUpdates = []string{
	// PART 14 OIDC API-mode binds the browser callback to a native client poll.
	`ALTER TABLE external_auth_transactions ADD COLUMN request_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_transactions ADD COLUMN api_status TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_transactions ADD COLUMN api_result TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_transactions ADD COLUMN api_code_hash TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE external_auth_transactions ADD COLUMN state_used INTEGER NOT NULL DEFAULT 0`,
	`CREATE INDEX IF NOT EXISTS idx_external_auth_transactions_request ON external_auth_transactions(request_hash)`,
	`ALTER TABLE admin_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`,
	`ALTER TABLE admin_sessions ADD COLUMN idp_sid TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE admin_sessions ADD COLUMN idp_sub TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE ip_blocks ADD COLUMN block_type TEXT NOT NULL DEFAULT 'temporary'`,
	`ALTER TABLE ip_blocks ADD COLUMN offense_count INTEGER NOT NULL DEFAULT 0`,
	// PART 34: expose node identity in cluster listings without rebuilding rows.
	`ALTER TABLE cluster_nodes ADD COLUMN display_name TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE cluster_nodes ADD COLUMN public_url TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE cluster_nodes ADD COLUMN uptime_seconds INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE cluster_nodes ADD COLUMN system_info TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE cluster_nodes ADD COLUMN database_info TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE cluster_nodes ADD COLUMN tor_info TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE cluster_nodes ADD COLUMN telemetry_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP`,
	// PART 8: preserve the earlier observed-origin columns while adding the
	// canonical host, scheme, and source fields without rebuilding the table.
	`ALTER TABLE learned_origins ADD COLUMN host TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE learned_origins ADD COLUMN scheme TEXT NOT NULL DEFAULT 'https'`,
	`ALTER TABLE learned_origins ADD COLUMN source TEXT NOT NULL DEFAULT 'trusted_proxy'`,
}
