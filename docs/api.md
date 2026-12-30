# API Reference

## REST API

Management REST routes are versioned under `/api/{api_version}/...`
(default `v1`). REST success and error responses use the shared API
envelope. Swagger returns an OpenAPI document, and GraphQL uses its
protocol-defined response format; both describe the same REST surface.

### Endpoints

The configured API version defaults to `v1`; replace `{api_version}` below
with that value. Routes and request/response schemas are also exposed by the
instance's OpenAPI document at `/api/{api_version}/server/swagger`.

#### Health and discovery

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/api/{api_version}` | Public | API root; returns the same discovery envelope as `/api/autodiscover`. A trailing slash redirects to the canonical path. |
| GET | `/server/healthz` | Public | Content-negotiated health page/API response. |
| GET | `/healthz` | Public, when enabled | Root health alias. |
| GET | `/api/{api_version}/server/healthz` | Public | Versioned health response. |
| GET | `/api/healthz` | Public | Unversioned health alias. |
| GET | `/api/autodiscover` | Public | Client connection and server capability discovery. |

The shared health document reports `features.tor` and `features.i2p` with
`enabled`, `running`, `state`, `status`, and `hostname` fields; I2P also
reports its provider. `status` is always `disabled`, `starting`, `healthy`,
or `unavailable`, while `state` carries the operator lifecycle value.
`checks.dns_listener` reports whether the configured Do53 service is bound.
Unavailable overlays degrade health without taking down the clearnet server.
The browser health page always includes a manual `Refresh` link and a
`Last checked` timestamp. JavaScript adds a pausable 30-second refresh; users
who prefer reduced motion start paused. The page never uses a timed meta
refresh.

`/api/autodiscover` is unversioned. Both it and `/api/{api_version}` use the
standard `{"ok":true,"data":{...}}` JSON envelope and return the same discovery
document. The `data` object contains `api.current_version`, `name`,
`version`, public `urls`, CLI and agent version maps, and their minimum
versions. Onion and I2P addresses appear only when the corresponding
`server.tor.expose` or `server.i2p.expose` setting is enabled. The endpoint
does not publish configuration settings or a schema. It inventories
operator-provisioned assets from `{data_dir}/cli/` (or
`cli.binary_download.dir`) and publishes only files whose SHA-256 matches
`sha256.txt`. Missing files and checksum mismatches are omitted.

#### Browser reports

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| POST | `/api/{api_version}/server/reports/csp` | Public; per-IP rate-limited | Accept legacy `application/csp-report` or Reporting API `application/reports+json` CSP violations. |
| POST | `/api/{api_version}/server/reports/nel` | Public; per-IP rate-limited | Accept Network Error Logging reports. |
| POST | `/api/{api_version}/server/reports/deprecation`, `/intervention`, `/crash` | Public; per-IP rate-limited | Accept the matching Reporting API report type. |
| POST | `/api/{api_version}/server/reports/error` | Public; per-IP rate-limited | Accept allow-listed frontend error fields as `application/json`. |
| POST | `/api/{api_version}/server/reports/default` | Public; per-IP rate-limited | Accept CSP, deprecation, intervention, and crash reports from the default reporting group. |

Supported media types receive `204 No Content`, including malformed payloads;
unsupported media types receive `415`, unknown report names `404`, unsupported
methods `405`, and exhausted per-IP buckets `429` with `Retry-After`. Every
response is empty. The sink logs only allow-listed, sanitized fields and does
not associate reports with authenticated users or write them to the database.

Server Admins manage report collection and response-header behavior at
`/server/{admin_path}/security/report-settings`. The corresponding
`GET`/`PATCH` API is
`/api/{api_version}/server/{admin_path}/security/report-settings`; it reads and
writes only `web.reports.*`, `web.csp.reports_*`, `web.headers.nel_*`, and
`web.headers.server_timing_in_debug_only`. PATCH accepts a partial nested
`web` object, rejects unknown keys with `400`, and returns `422` for invalid
values.

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/api/{api_version}/cli/binaries/{project_name}-cli-{os}-{arch}[.exe]` | Public by default; Bearer token when `cli.binary_download.require_auth` is true | Download a verified CLI release binary. |
| GET | `/api/{api_version}/agent/binaries/{project_name}-agent-{os}-{arch}[.exe]` | Bearer token with `agent` scope | Download a verified agent release binary. |

#### Public server information

`/server` permanently redirects to `/server/about`. The server-rendered pages
are available at `/server/about`, `/server/help`, `/server/help/mcp`,
`/server/privacy`, `/server/terms`, `/server/contact`, `/server/dpo`,
`/server/preferences`, and `/server/preferences/sync`. The Terms page uses the
built-in United States default unless an operator override is set. The public
contact chooser and its typed forms use CSRF-protected `POST /server/contact`.
The MCP help page shows the
request-resolved endpoint, aliases, token setup, connection examples, live
tools, and the configured project guide. The privacy page displays the
effective deployment privacy settings. Its consent form posts to
`POST /server/consent`; when data sale is enabled, the privacy page provides
the `POST /server/ccpa` opt-out control. The preferences page includes consent
and CCPA toggles, consent-gated theme/language choices, and a guest-cookie reset
that clears browser storage. These browser forms require the double-submit
CSRF token. The sync page exports a canonical share URL and unpadded base64url
code, and imports links, query strings, or codes without storing preferences on
the server. Import is additive and writes cookies only when that browser has
accepted Preferences consent.

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/api/{api_version}/server/about` | Public | Read the localized About source and format used by the public page. |
| GET | `/api/{api_version}/server/terms` | Public | Read localized Terms source and format; the built-in terms are returned when no override is configured. |
| GET | `/api/{api_version}/server/privacy` | Public | Read effective privacy, cookie, retention, sharing, and conditional CCPA data. |
| GET | `/api/{api_version}/server/help/mcp` | Public | Read MCP endpoint URL, aliases, Bearer scheme, live standard-token tools, and project guide. |
| GET | `/api/{api_version}/server/preferences` | Public | Read the current browser's effective guest theme, language, and application preferences. |
| GET | `/api/{api_version}/server/preferences/sync` | Public | Export guest preferences with a canonical share URL and short code. |
| GET | `/api/{api_version}/server/preferences/sync/import` | Public | Import guest preference cookies from direct query values or a shared `code`. |
| POST | `/api/{api_version}/server/preferences` | Public | Apply a partial guest preference update from JSON or form fields. |
| POST | `/api/{api_version}/server/mcp` | Bearer token required | MCP Streamable HTTP endpoint (JSON-RPC 2.0, protocol revision `2026-07-28`). The direct aliases are `/api/mcp` and `/mcp`. |

The matching server-rendered routes are `GET /server/preferences/sync`,
`POST /server/preferences/sync`, and `GET /server/preferences/sync/import`.
The sync page negotiates HTML, plain text, and JSON; web import and save
always redirect with `303` and no response body. API save returns
`400 VALIDATION_FAILED` only when none of the supplied values pass validation.
`theme`, `lang`, and `redxt_pref_*` values are portable; consent, CCPA, build,
session, CSRF, and other credential cookies are never exported or imported.

MCP help is also available as HTML at `GET /server/help/mcp`. Its project
expansion is configured at `server.pages.help.mcp` in the merged configuration.

MCP accepts only `POST` and requires `Authorization: Bearer ...` on every
request. It has no session state or `initialize` handshake. Each request
supplies `MCP-Protocol-Version`, `Mcp-Method`, and the matching JSON-RPC
`_meta.io.modelcontextprotocol/protocolVersion`; `tools/call` also supplies
`Mcp-Name`. The caller's token scope filters the tools returned by
`tools/list` and accepted by `tools/call`. Browser `Origin` values must match
the request's own public origin or an explicit CORS origin; a wildcard CORS
default does not authorize MCP origins.

The privacy response is derived from the effective `server.privacy`
configuration. The `ccpa` object is present only when
`data.sold` is true and reports the current request's `ccpa_opt_out` cookie.
The `content.data_usage` field switches between the built-in sold and not-sold
Markdown text.

#### Authentication

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| POST | `/api/{api_version}/server/auth/register` | Public | Register when registration is enabled. |
| POST | `/api/{api_version}/server/auth/invite/user/{code}` | Public | Register from an invitation. |
| POST | `/api/{api_version}/server/auth/login` | Public | Create a session or begin a second-factor challenge. |
| POST | `/api/{api_version}/server/auth/passkey/primary/challenge` | Public | Start a discoverable Server Admin passkey sign-in. |
| POST | `/api/{api_version}/server/auth/passkey/primary/verify` | Public | Verify the one-use assertion and issue an admin API token. |
| POST | `/api/{api_version}/server/auth/2fa` | Public challenge | Complete a pending second-factor challenge. |
| POST | `/api/{api_version}/server/auth/logout` | Session | End the current session. |
| POST | `/api/{api_version}/server/auth/password/forgot` | Public | Request a password reset. |
| POST | `/api/{api_version}/server/auth/password/reset` | Public reset token | Set a password using a reset token. |
| POST | `/api/{api_version}/server/auth/verify/{code}` | Public | Verify an email address. |

Account lockout responses use `403 ACCOUNT_LOCKED`. Temporary locks set the
remaining wait in the HTTP `Retry-After` header; the canonical error body does
not include retry timing. Permanent locks omit that header. The browser
sign-in form shows the remaining wait time or directs the user to reset the
password or contact an administrator for a permanent lock.

#### Server admin

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET, PATCH | `/api/{api_version}/server/{admin_path}/url/settings` | Bearer operator or Server Admin token; PATCH requires global scope | Read or update `server.public_origin` and URL-detection settings. GET returns writable values under `settings` and reports detected domains and the inferred wildcard. Invalid fields return `422` with the setting key. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/ssl` | Bearer operator token or stored Server Admin token | Read or update SSL/TLS and ACME settings. DNS credential values are write-only. |
| POST | `/api/{api_version}/server/{admin_path}/ssl/renew` | Global-scope Bearer operator or Server Admin token | Force renewal of managed ACME certificates. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/ssl/dns-credentials` | Bearer Server Admin token; PATCH requires global scope and `current_password` | Read credential names and set status, or update encrypted values. PATCH returns lego-reported missing or invalid variable names in `warnings`; values are never returned. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/network/i2p` | Bearer operator or Server Admin token; PATCH requires global scope | Read I2P provider status and the `enabled`, `binary`, and `sam_address` settings, or merge validated settings and restart the provider. |
| POST | `/api/{api_version}/server/{admin_path}/network/i2p/validate` | Bearer operator or Server Admin token | Validate submitted I2P settings without saving; returns `valid` and field errors. |
| POST | `/api/{api_version}/server/{admin_path}/network/i2p/restart` | Global-scope Bearer operator or Server Admin token | Restart the enabled I2P provider; returns conflict when I2P is disabled. |
| POST | `/api/{api_version}/server/{admin_path}/network/i2p/regenerate` | Global-scope Bearer operator or Server Admin token | Replace the persisted destination and restart the eepsite; the previous `.b32.i2p` address stops working. |
| GET | `/api/{api_version}/server/{admin_path}/network/geoip` | Bearer operator or Server Admin token | Read country rules, unknown-location and Tor behavior, content restrictions, presets, and database status. |
| PATCH | `/api/{api_version}/server/{admin_path}/network/geoip` | Global-scope Bearer operator or Server Admin token | Partially update the GeoIP policy; country lists use uppercase ISO 3166-1 alpha-2 codes and behavior values are `allow` or `block`. |
| POST | `/api/{api_version}/server/{admin_path}/network/geoip/update` | Global-scope Bearer operator or Server Admin token | Schedule an immediate GeoIP database refresh; returns `202`. |
| GET | `/api/{api_version}/server/{admin_path}/network/blocklists` | Bearer operator or Server Admin token | Read blocklist settings, aggregate counts, and source status. |
| PATCH | `/api/{api_version}/server/{admin_path}/network/blocklists` | Global-scope Bearer operator or Server Admin token | Partially update enforcement, action (`reject` or `drop`), automatic refresh, rejection message, and blocked-request logging. |
| GET | `/api/{api_version}/server/{admin_path}/network/blocklists/stats` | Bearer operator or Server Admin token | Read aggregate blocklist statistics. |
| GET | `/api/{api_version}/server/{admin_path}/network/blocklists/check/{ip}` | Bearer operator or Server Admin token | Check whether an IP address matches an active blocklist. |
| POST | `/api/{api_version}/server/{admin_path}/network/blocklists/sources` | Global-scope Bearer operator or Server Admin token | Add a source with a unique lowercase ID, type (`ip` or `domain`), and HTTPS URL; format defaults to `auto` and enabled defaults to true. |
| PATCH | `/api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}` | Global-scope Bearer operator or Server Admin token | Update source URL, type, format, or enabled state. |
| DELETE | `/api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}` | Global-scope Bearer operator or Server Admin token | Remove an operator-added source. |
| POST | `/api/{api_version}/server/{admin_path}/network/blocklists/update` | Global-scope Bearer operator or Server Admin token | Refresh all enabled sources and return per-source results; optional `force` bypasses only the freshness interval. |
| POST | `/api/{api_version}/server/{admin_path}/network/blocklists/update/{id}` | Global-scope Bearer operator or Server Admin token | Refresh one source and return its result; optional `force` bypasses only the freshness interval. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/security/settings` | Bearer operator or Server Admin token; PATCH requires global scope | Read or partially update security, lockout, IP-blocking, CORS, CSP, and HSTS settings. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/security/ratelimit` | Bearer operator or Server Admin token; PATCH requires global scope | Read or update the six request-class budgets and their windows. |
| GET | `/api/{api_version}/server/{admin_path}/security/allowlist` | Bearer operator or Server Admin token | List trusted addresses and CIDRs. |
| POST | `/api/{api_version}/server/{admin_path}/security/allowlist` | Global-scope Bearer operator or Server Admin token | Add an address or CIDR with an optional description; normalized duplicates return `409`. |
| DELETE | `/api/{api_version}/server/{admin_path}/security/allowlist/{id}` | Global-scope Bearer operator or Server Admin token | Remove an allowlist entry by its base64url-encoded normalized CIDR ID. |
| GET | `/api/{api_version}/server/{admin_path}/security/allowlist/check/{ip}` | Bearer operator or Server Admin token | Check whether an IP is allowlisted. |
| GET, POST | `/api/{api_version}/server/{admin_path}/security/blocked-ips` | Bearer operator or Server Admin token; POST requires global scope | List runtime blocks or manually block an address/CIDR with an optional reason and duration. |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Bearer operator or Server Admin token; PATCH and DELETE require global scope | Read details, extend or make a block permanent, or unblock it. A CIDR path uses `_` instead of `/`. |
| POST | `/api/{api_version}/server/{admin_path}/security/blocked-ips/bulk` | Global-scope Bearer operator or Server Admin token | Unblock up to 500 addresses or CIDRs. |
| GET | `/api/{api_version}/server/{admin_path}/security/blocked-ips/export` | Bearer operator or Server Admin token | Download current blocks as CSV or JSON. |
| DELETE | `/api/{api_version}/server/{admin_path}/security/blocked-ips/expired` | Global-scope Bearer operator or Server Admin token | Purge expired temporary blocks without deleting active, permanent, or manually released history. |
| GET | `/api/{api_version}/server/{admin_path}/network/tor` | Bearer operator or Server Admin token | Read Tor status, settings, and the onion address. |
| PATCH | `/api/{api_version}/server/{admin_path}/network/tor` | Bearer operator or Server Admin token | Validate and save Tor settings. |
| POST | `/api/{api_version}/server/{admin_path}/network/tor/validate` | Bearer operator or Server Admin token | Validate submitted settings without saving. |
| POST | `/api/{api_version}/server/{admin_path}/network/tor/restart` | Bearer operator or Server Admin token | Restart the Tor process. |
| POST | `/api/{api_version}/server/{admin_path}/network/tor/regenerate` | Bearer operator or Server Admin token | Regenerate the onion address; the previous address stops working. |
| GET, POST, DELETE | `/api/{api_version}/server/{admin_path}/network/tor/vanity` | Bearer operator or Server Admin token | Read search status, start one vanity search, or cancel it. A running search does not survive restart; saved candidates do. |
| POST | `/api/{api_version}/server/{admin_path}/network/tor/vanity/apply` | Bearer operator or Server Admin token | Activate a saved vanity candidate. |
| POST | `/api/{api_version}/server/{admin_path}/network/tor/import` | Bearer operator or Server Admin token | Import external Tor service keys. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/branding` | Bearer operator or Server Admin token | Read or partially update branding, SEO, and UI settings. Image fields accept an HTTPS URL, a data URI, or a filename already under `{data_dir}/assets/`; multipart upload is handled by the web form. Invalid values return `422`; unknown keys return `400`. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/announcements` | Bearer operator or Server Admin token | Read or replace `web.announcements` (`enabled` and the full `messages` list). Invalid or duplicate IDs, unsupported types, invalid times, or an end time not after the start return `422`. |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Bearer token owned by that Server Admin | Read the caller's username, account email, and OpenPGP public key; other admins are not visible. |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Non-read-only Bearer token owned by that Server Admin | Update the caller's username or set/clear its validated OpenPGP public key. Username changes use the admin reserved-name and route-collision checks. |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/password` | Non-read-only Bearer token owned by that Server Admin | Change the caller's password after verifying `current_password`; `new_password` follows `server.security.password`. Existing browser sessions are revoked, the CSRF secret rotates, and the action is audited. |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Bearer token owned by that Server Admin | Read the default token's prefix and mask. |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Global-scope Bearer token owned by that Server Admin | Replace the default token and return the new `adm_` value once. |
| GET | `/api/{api_version}/server/{admin_path}/security/tokens` | Bearer operator or stored Server Admin token | List all token metadata, including whether an active token has reached the configured rotation reminder age; secrets and hashes are never returned. |
| DELETE | `/api/{api_version}/server/{admin_path}/security/tokens/{id}` | Global-scope Bearer operator or Server Admin token | Revoke a token while retaining its audit history. |
| POST | `/api/{api_version}/server/{admin_path}/security/tokens/{id}/rotate` | Global-scope Bearer operator or Server Admin token | Replace the token secret and return it once; its scope and expiry are preserved. |
| GET | `/api/{api_version}/server/{admin_path}/security/locked-accounts` | Bearer operator or Server Admin token | List accounts with an active temporary or permanent lock, including account kind, numeric ID, expiry, and permanent-lock state. |
| DELETE | `/api/{api_version}/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Global-scope Bearer operator or Server Admin token | Clear a user's or admin's lockout state and failure history; `kind` is `user` or `admin`. |
| GET | `/api/{api_version}/server/{admin_path}/pages` | Bearer operator or Server Admin token | Read configured page content, contact-form controls, and the configured MCP help section. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/pages/{page}` | Bearer operator or Server Admin token; PATCH requires global scope | Read or update About, Privacy, Terms, Contact, or Help settings. About, Privacy, and Terms accept `{ "format": "md|html|txt", "body": "..." }` or a locale-to-body object. Contact PATCH accepts enabled/captcha/site-key/secret/success-message fields; secret values are never returned. Help edits the MCP project guide. |
| DELETE | `/api/{api_version}/server/{admin_path}/pages/{page}` | Global-scope Bearer operator or Server Admin token | Remove an About, Privacy, or Terms override, or reset Help to its default project guide. |
| POST | `/api/{api_version}/server/{admin_path}/pages/{page}/preview` | Bearer operator or Server Admin token | Sanitize and render submitted page content without saving it; accepts `format` and `body`, returns rendered `html`. |
| GET, POST | `/api/{api_version}/server/{admin_path}/agents` | Bearer operator or stored Server Admin token | List admin-scoped agents or create a registration token. POST accepts `name` and optional `tags`; the new `adm_` token is shown once and expires after 24 hours until registration. |
| POST | `/api/{api_version}/server/{admin_path}/agents/register` | Admin agent token (`adm_`, scope `agent`) | Register the pending agent once with hostname, OS, architecture, version, tags, and optional display name. Returns the Ed25519 public key and its key ID for the agent to pin in `agent.yml`. |
| POST | `/api/{api_version}/server/{admin_path}/agents/heartbeat` | Registered admin agent token | Update liveness, IP address, uptime, version, and update availability. |
| POST | `/api/{api_version}/server/{admin_path}/agents/report` | Registered admin agent token | Store up to 100 oldest-first metric samples. |
| GET | `/api/{api_version}/server/{admin_path}/agents/policy?after_seq={n}` | Registered admin agent token | Poll signed instructions after sequence `n`; IDEA.md currently defines no project-specific types, while the server supports its built-in key rollover and revocation instructions. Returns the active signing key ID and public key in `X-Redxt-Agent-Signing-Key-ID` and `X-Redxt-Agent-Signing-Public-Key`. The agent verifies Ed25519 envelopes and validity/replay fields, then persists accepted key state. |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/agents/{name}` | Bearer operator or stored Server Admin token | Read details, update the name/tags, or remove the agent and its metric history. |
| POST | `/api/{api_version}/server/{admin_path}/agents/{name}/token` | Bearer operator or stored Server Admin token | Regenerate the agent credential and return it once with `Cache-Control: no-store`. |
| GET | `/api/{api_version}/server/{admin_path}/agents/{name}/metrics` | Bearer operator or stored Server Admin token | Read up to 1,000 most recent metric samples (`limit` defaults to 100). |
| GET, POST | `/api/{api_version}/server/{admin_path}/backup` | Bearer Server Admin token for GET; global-scope token for POST | List archive metadata or create and verify a manual backup. |
| POST | `/api/{api_version}/server/{admin_path}/backup/restore` | Global-scope Bearer operator or Server Admin token | Restore a named archive after verification; accepts `backup_file` and, when encrypted, `password`, then gracefully exits for service-manager restart. |
| GET, DELETE | `/api/{api_version}/server/{admin_path}/backup/{id}` | Bearer Server Admin token for GET; global-scope token for DELETE | Read archive metadata or delete an archive; deletion of a retained incremental base returns a conflict. |
| GET | `/api/{api_version}/server/{admin_path}/backup/{id}/download` | Bearer Server Admin token | Download the archive with private no-store caching. |

Blocklist source URLs must use HTTPS and cannot resolve to private, loopback,
link-local, or other prohibited destinations; redirects to those destinations
are rejected. Source formats are `auto`, `plain`, `cidr`, and `hosts`, with
`cidr` and `hosts` limited to IP sources. The built-in `firehol_level1` source
is read-only. Adding or editing a source does not fetch it; the update routes
fetch explicitly, and a fetch or parse failure appears as a sanitized per-source
result. Deleting an operator-added source stops future scheduled fetches but
keeps its last parsed data until replacement or cache expiry.

The operator token can call SSL routes but is not tied to a personal admin
account, so it cannot read or regenerate a profile token. Regeneration makes
the previous default token unusable. Token list and rotate responses omit
stored hashes; rotate responses use `Cache-Control: no-store`.
Backup creation accepts a JSON object with optional `filename`, `password`,
`include_ssl`, and `include_data` fields. An omitted password uses the
configured backup encryption password. Responses expose archive metadata only,
never an on-disk path or checksum. Restore accepts `{"backup_file":"...",
"password":"..."}`; an encrypted archive without a password returns
`VALIDATION_FAILED`. `POST /api/{api_version}/server/{admin_path}/backup/test`
accepts an optional `backup_file` and `password`. With no file it verifies the
newest full archive plus available daily/hourly incrementals and their bases;
with a file it verifies that archive and its required base. The response lists
the result and failed check for each tested archive without exposing paths.

Agent management is available at Server Admin, organization, and personal-user
scopes. Each agent receives a scoped, one-time enrollment credential; its token
is limited to registration, heartbeat, reporting, signed-policy polling, and
verified agent-binary download. Organization and personal agent routes use
the `/orgs/{slug}/agents` and `/users/agents` prefixes. Signed instructions
are closed-schema assignments such as DNS secondary zones and DHCP relay
links; they cannot carry arbitrary commands or scripts. See the
[integrations guide](integrations.md#client-agent-and-cluster-connections).

#### Users and credentials

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET, PATCH | `/api/{api_version}/users` | Bearer token or session | Read or update the current profile. |
| GET, PATCH | `/api/{api_version}/users/settings` | Bearer token or session | Read or update account preferences. |
| GET | `/api/{api_version}/users/security` | Bearer token or session | Read security settings. |
| POST | `/api/{api_version}/users/security/password` | Session | Change the password. |
| POST | `/api/{api_version}/users/security/email` | Session | Change the email address. |
| POST | `/api/{api_version}/users/security/2fa` | Session | Start enrollment after re-entering `current_password`; returns the one-time TOTP seed and provisioning URI. |
| POST | `/api/{api_version}/users/security/2fa/confirm` | Session | Verify the authenticator code; returns ten recovery keys once and leaves 2FA pending. |
| POST | `/api/{api_version}/users/security/recovery-keys/ack` | Session | Acknowledge that recovery keys were saved and activate the pending second factor. |
| POST | `/api/{api_version}/users/security/2fa/disable` | Session | Disable two-factor authentication after password confirmation. |
| GET | `/api/{api_version}/users/security/sessions` | Bearer token or session | List the current user's sessions with `page`/`limit` pagination and the standard pagination envelope. |
| DELETE | `/api/{api_version}/users/security/sessions/{session_id}` | Bearer token or session | Revoke one of the current user's sessions. |
| GET, POST | `/api/{api_version}/users/tokens` | Bearer token or session for GET; session for POST | List or issue API tokens. |
| GET | `/api/{api_version}/users/tokens/{token_id}` | Bearer token or session | Read token metadata without returning its secret or hash. |
| POST | `/api/{api_version}/users/tokens/{token_id}/rotate` | Session | Replace the token secret, preserve its settings, and return the new secret once with `Cache-Control: no-store`. |
| DELETE | `/api/{api_version}/users/tokens/{token_id}` | Session | Revoke an API token. |
| POST | `/api/{api_version}/users/invites/{code}` | Session | Accept an organization invitation. |
| GET | `/api/{api_version}/users/{username}` | Public | Read a public user profile. |

User tokens default to `global` scope within the issuer's role permissions and
do not expire unless an expiry is selected or configured. `read` tokens can
call read operations; `read-write` tokens can read and write but cannot delete;
`global` uses all operations the issuer's role permits. Token creation accepts
`scope` and `expires_in_days`; the HTML form also offers common expiry choices
and a custom day count. `agent` scope is reserved for the agent registration
flow.

#### Organizations and custom domains

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET, POST | `/api/{api_version}/orgs` | Bearer token for GET; session for POST | List or create organizations. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}` | Organization membership; elevated role for changes | Read, update, or delete an organization. |
| GET, PATCH | `/api/{api_version}/orgs/{slug}/settings` | Organization membership; elevated role for changes | Read or update organization settings. |
| POST | `/api/{api_version}/orgs/{slug}/transfer` | Organization owner | Transfer ownership. |
| GET | `/api/{api_version}/orgs/{slug}/members` | Organization member | List members. |
| PATCH, DELETE | `/api/{api_version}/orgs/{slug}/members/{member_id}` | Organization admin or owner | Change a member role or remove a member. |
| GET, POST | `/api/{api_version}/orgs/{slug}/invites` | Organization member for GET; elevated role for POST | List or create invitations. |
| DELETE | `/api/{api_version}/orgs/{slug}/invites/{invite_id}` | Organization admin or owner | Revoke an invitation. |
| GET | `/api/{api_version}/orgs/{slug}/audit` | Organization member | Read the organization audit history. |
| GET | `/api/{api_version}/orgs/{slug}/tokens` | Organization member | List organization token metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` | Organization admin or owner | Revoke an organization token. |
| GET, POST | `/api/{api_version}/orgs/{slug}/zones` | Organization member for GET; admin or owner for POST | List or create DNS zones. Creation returns a pending zone and a one-time `_verify.<zone>` TXT challenge. POST may include an organization-owned `template_id` and declared `variables` map; the template's records are validated and inserted atomically with the zone. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Organization member | Read a DNS zone. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec` | Organization member | Read DNSSEC zone settings, public signing-key metadata, and SHA-256 DS records. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys` | Organization member | List public signing-key metadata. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys` | Organization admin or owner | Generate an encrypted-at-rest ECDSA P-256, ECDSA P-384, or Ed25519 signing key for an active DNSSEC-enabled zone. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/export` | Organization member | Download the zone and records as BIND (default), JSON, or CSV. |
| POST | `/api/{api_version}/orgs/{slug}/zones/import` | Organization admin or owner | Import a BIND master file; returns a pending zone, one-time verification challenge, and record count. |
| PATCH, DELETE | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Organization admin or owner | Update or delete a DNS zone. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/verification` | Organization admin or owner | Verify the published TXT challenge and activate the zone. |
| GET, POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records` | Organization member for GET; editor, admin, or owner for POST | List or create validated DNS records. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Organization member | Read a DNS record. |
| PATCH | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Organization editor, admin, or owner | Update a DNS record. |
| DELETE | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Organization admin or owner | Delete a DNS record. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/grants` | Organization admin or owner | Grant a member access to a zone. |
| DELETE | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/grants/{member_id}` | Organization admin or owner | Revoke a member's zone grant. |

DNSSEC-enabled zones are signed by the authoritative service. The zone pages
and API expose public DNSKEY and DS information; private signing keys remain
encrypted at rest. Key generation, rollover state, denial proofs, and
integrity checks are handled by the DNSSEC service and scheduler.
| GET, POST | `/api/{api_version}/orgs/{slug}/domains` | Organization member for GET; elevated role for POST | List or add custom domains. |
| PATCH, DELETE | `/api/{api_version}/orgs/{slug}/domains/{domain_id}` | Organization admin or owner | Update or remove a custom domain. |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain_id}/verification` | Organization member | Read domain verification instructions. |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain_id}/verify` | Organization admin or owner | Verify a custom domain. |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain_id}/suspend` | Organization admin or owner | Suspend a custom domain. |

The API currently exposes user, organization, and custom-domain management;
Zone names are unique across organizations and remain pending until the owner
publishes the TXT value returned by zone creation at `_verify.<zone>`. The
server-rendered organization page also provides zone creation, record entry,
ownership verification forms, and BIND, JSON, and CSV downloads. After creating
a zone it redirects to the zone page, where the pending TXT instructions
remain available to authorized organization administrators. The recoverable
challenge is encrypted at rest and cleared after verification. Record owners
and RDATA are validated before storage, and every zone and record lookup is
organization-scoped.

Zone import accepts `application/json` with a zone name and a BIND
master-file string, up to 10 MiB:

```json
{
  "name": "example.test",
  "master_file": "$ORIGIN example.test.\n$TTL 3600\n@ IN SOA ns1.example.test. hostmaster.example.test. 1 86400 7200 3600000 3600\n@ IN NS ns1.example.test.\nns1 IN A 192.0.2.53\n"
}
```

The import requires one apex SOA, accepts only IN records within the named
zone, and rejects `$INCLUDE`. The zone and all records are stored atomically
and remain pending until the TXT ownership challenge is verified. The success
envelope's `data` contains `zone`, `verification` (`name`, `type`, `value`),
and `record_count`. The challenge value is returned once and encrypted at
rest. Imported records are normalized to DNS presentation data; comments and
source formatting are not retained.

Versioned REST endpoints default to JSON. `Accept: application/json` takes
priority over client detection; `Accept: text/plain`, detected HTTP tools, and
the `.txt` suffix select the API's plain-text serializer. A declared binary
route keeps its bytes and media type for every `Accept` value, and its `.txt`
form is `404`. Health, GraphQL, Swagger, autodiscovery, and MCP retain their
endpoint-specific response contracts.

## DNS management and dynamic updates

Organization DNS routes are scoped to the requested organization and enforced
against the caller's role and token capabilities. In addition to zone and
record CRUD, the API provides DNS key and DDNS management:

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/api/{api_version}/orgs/{slug}/keys/tsig` | List TSIG key metadata or create a key; the secret is returned once. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Read, change grants/lifecycle, or revoke a TSIG key. |
| GET, POST | `/api/{api_version}/orgs/{slug}/keys/gss-tsig` | List or register a Kerberos principal with update-only zone grants. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Read, change, or disable a GSS-TSIG identity. |
| GET, POST | `/api/{api_version}/orgs/{slug}/keys/sig0` | List or register a public SIG(0) KEY identity with update grants. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Read, change, or revoke a SIG(0) identity. |
| GET, POST | `/api/{api_version}/orgs/{slug}/ddns/hosts` | List DDNS hosts or create one and disclose its host credential once. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Read host history, change settings, or remove the host. |
| POST | `/api/{api_version}/ddns/update` | Update the caller's host using its host-scoped credential. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/transfers` | Read transfer state and history. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/transfers/notify` | Notify configured secondary servers about a zone change. |

DNS UPDATE requests use the DNS wire protocol over the configured DNS
transports, not a REST request. They require an enabled zone and a valid
TSIG, SIG(0), or configured GSS-TSIG identity with a matching update grant.
The CLI command `redxt-cli dns update` accepts BIND-style update scripts and
can sign requests with TSIG or SIG(0). The `ddns` host also exposes
DuckDNS-compatible `/update`, DynDNS2/No-IP-compatible `/nic/update`,
FreeDNS-compatible `/update.php`, and ACME-DNS-compatible `/register` and
`/update` compatibility paths. See the
[integrations guide](integrations.md#dynamic-dns).

## DHCP and PXE

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/api/{api_version}/orgs/{slug}/dhcp/scopes` | List or create DHCPv4/v6 scopes. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Read, update, or remove a scope. |
| GET, POST | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations` | List or add reservations. |
| PATCH, DELETE | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}` | Update or remove a reservation. |
| GET | `/api/{api_version}/orgs/{slug}/dhcp/leases` | List the organization's leases; API tokens require the `dhcp:leases:read` capability. |
| POST | `/api/{api_version}/orgs/{slug}/dhcp/leases/{lease_id}/release` | Release a lease and apply its configured DNS cleanup policy. |
| GET, POST | `/api/{api_version}/orgs/{slug}/boot-profiles` | List or create organization boot profiles from published assets. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Read, update, or remove a boot profile. |
| GET, POST | `/api/{api_version}/server/{admin_path}/boot-assets` | List or upload instance boot assets (Server Admin). |
| POST | `/api/{api_version}/server/{admin_path}/boot-assets/import` | Import an asset from a validated HTTP(S) URL (Server Admin). |
| GET, DELETE | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}` | Read or revoke an asset (Server Admin). |
| PATCH | `/api/{api_version}/server/{admin_path}/tftp/access` | Set the read-only TFTP source policy to private ranges, all sources, or explicit CIDRs. |

DHCP scopes carry explicit server or relay assignments, client options,
optional RFC 2136 lease-to-DNS policy, and an optional architecture-matched
PXE profile. DHCP lease updates use DHCID ownership checks so they do not
replace unrelated DNS records. TFTP is read-only; boot assets are uploaded or
imported through the authenticated Server Admin routes. Profile-scoped HTTP(S)
boot files are served at `/pxeboot/{profile_id}/{asset_path}` and are governed
by the boot profile's own access policy, independent of the TFTP CIDR policy.
See the [integrations guide](integrations.md#dhcp-and-network-boot).

## DNS-over-HTTPS

The native DoH endpoint is served at `/dns-query` over HTTPS and uses the
same authoritative answer engine as the UDP/TCP DNS listener. Separate DoT
and DoQ listeners use that engine when enabled and a usable TLS certificate
is available. A trusted
reverse proxy may terminate TLS and report the effective scheme through the
trusted-proxy configuration.

- `GET /dns-query?dns={base64url-message}` — the `dns` value is unpadded
  base64url-encoded DNS wire data.
- `POST /dns-query` — send DNS wire data with
  `Content-Type: application/dns-message`.

Successful DNS exchanges return `application/dns-message`; a DNS-level error
such as REFUSED is carried in the DNS response rather than converted to an
HTTP error. Conditional forwarding is available for configured policies and
client groups; redxt is not an open resolver for arbitrary third-party names.
DNSCrypt and encrypted upstream transports are not currently available.

## Swagger UI

- UI: `/server/docs/swagger`
- JSON: `/api/v1/server/swagger` (alias: `/api/swagger`)

## GraphQL

- GraphiQL UI: `/server/docs/graphql`
- Endpoint: `POST /api/v1/server/graphql` (alias: `POST /api/graphql`)

### Schema

GraphQL exposes one query field for each unauthenticated, non-binary GET
operation. Binary responses, protected reads, internal operations, and all
state-changing operations remain REST-only. Field names come from the
OpenAPI `operationId` in lowerCamelCase; a leading `get`, `list`, `read`,
or `fetch` is removed unless that would collide with another field, in
which case the verb remains. Path and query parameters become arguments;
header parameters do not. Response fields use lowerCamelCase GraphQL names
and map back to their JSON property names when results are narrowed.

GraphQL errors include `extensions.code` and `extensions.status`. REST
application errors preserve their stable API code and HTTP status; internal
failures return a sanitized server error.
