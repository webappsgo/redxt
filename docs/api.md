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
The hostname is empty unless the matching `tor.publish_address` or
`i2p.publish_address` setting is enabled; disabling exposure does not change
the overlay health status.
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
`tor.publish_address` or `i2p.publish_address` setting is enabled. The endpoint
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
`/server/preferences`, and `/server/preferences/sync`. A successful contact
submission renders the configured success message in the final POST response.
The Terms page uses the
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
expansion is configured at `page.help.mcp` in the merged configuration.

MCP accepts only `POST` and requires `Authorization: Bearer ...` on every
request. It has no session state or `initialize` handshake. Each request
supplies `MCP-Protocol-Version`, `Mcp-Method`, and the matching JSON-RPC
`_meta.io.modelcontextprotocol/protocolVersion`; `tools/call` also supplies
`Mcp-Name`. The caller's token scope filters the tools returned by
`tools/list` and accepted by `tools/call`. Browser `Origin` values must match
the request's own public origin or an explicit CORS origin; a wildcard CORS
default does not authorize MCP origins.

The privacy response is derived from the effective `privacy`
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
| GET, PATCH | `/api/{api_version}/server/{admin_path}/url/settings` | Bearer operator or Server Admin token; PATCH requires global scope | Read or update only `server.public_origin`. GET also returns readonly detected domains and the inferred wildcard. Unknown or readonly fields return `400`; an invalid origin returns `422` naming the setting. |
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
| GET, PATCH | `/api/{api_version}/server/{admin_path}/announcements` | Bearer operator or Server Admin token | Read or replace `announcements.messages` (the full message list; an empty list shows no banners). Invalid or duplicate IDs, unsupported types, invalid times, or an end time not after the start return `422`. |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Bearer token owned by that Server Admin | Read the caller's username, account email, and OpenPGP public key; other admins are not visible. |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Non-read-only Bearer token owned by that Server Admin | Update the caller's username or set/clear its validated OpenPGP public key. Username changes use the admin reserved-name and route-collision checks. |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/password` | Non-read-only Bearer token owned by that Server Admin | Change the caller's password after verifying `current_password`; `new_password` follows `security.password`. Existing browser sessions are revoked, the CSRF secret rotates, and the action is audited. |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Bearer token owned by that Server Admin | Read the default token's prefix and mask. |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Global-scope Bearer token owned by that Server Admin | Replace the default token and return the new `adm_` value once. |
| GET | `/api/{api_version}/server/{admin_path}/security/tokens` | Bearer operator or stored Server Admin token | List all token metadata, including whether an active token has reached the configured rotation reminder age; secrets and hashes are never returned. |
| DELETE | `/api/{api_version}/server/{admin_path}/security/tokens/{id}` | Global-scope Bearer operator or Server Admin token | Revoke a token while retaining its audit history. |
| POST | `/api/{api_version}/server/{admin_path}/security/tokens/{id}/rotate` | Global-scope Bearer operator or Server Admin token | Replace the token secret and return it once; its scope and expiry are preserved. |
| GET | `/api/{api_version}/server/{admin_path}/security/locked-accounts` | Bearer operator or Server Admin token | List accounts with an active temporary or permanent lock, including account kind, numeric ID, expiry, and permanent-lock state. |
| DELETE | `/api/{api_version}/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Global-scope Bearer operator or Server Admin token | Clear a user's or admin's lockout state and failure history; `kind` is `user` or `admin`. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/web` | Bearer operator or Server Admin token; PATCH requires global scope | Read or partially update `web.cors`, the four `web.headers.clear_site_data_*` booleans, and `healthz.root.enabled`; the response includes read-only well-known status. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/web/robots` | Bearer operator or Server Admin token; PATCH requires global scope | Read or partially update `allow` and `deny` path arrays. Empty arrays clear a list; each path must start with `/` and omit query strings and fragments. |
| GET | `/api/{api_version}/server/{admin_path}/web/robots/preview` | Bearer operator or Server Admin token | Preview the generated `robots.txt` body. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/web/security` | Bearer operator or Server Admin token; PATCH requires global scope | Read or partially update `contact`, RFC 3339 `expires`, and bare-host `keyservers`. Omitted fields remain unchanged. Contact accepts one HTTPS report URL, the current generated report-form URL (read-only if supplied), and an optional `mailto:`; an empty `mailto:` clears the email. Invalid values return `422`. |
| GET | `/api/{api_version}/server/{admin_path}/web/security/preview` | Bearer operator or Server Admin token | Preview the rendered `security.txt` document. |
| GET | `/api/{api_version}/server/{admin_path}/web/well-known` | Bearer operator or Server Admin token | Read supported well-known entry paths and their source and status. |
| GET | `/api/{api_version}/server/{admin_path}/web/well-known/preview/{name}` | Bearer operator or Server Admin token | Preview one supported well-known document (`security.txt`, `llms.txt`, or `pgp-key.asc`). |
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
| POST | `/api/{api_version}/orgs/{slug}/tokens` | Organization token manager | Create an organization token and show its secret once. |
| GET | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` | Organization token manager | Read token metadata without returning the secret. |
| DELETE | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` | Organization admin or owner | Revoke an organization token. |
| POST | `/api/{api_version}/orgs/{slug}/tokens/{token_id}/rotate` | Organization token manager | Replace a token secret in place and return the new secret once. |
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

## Scheduler management

Server Admins can list scheduled tasks, inspect one task, change its schedule,
run it immediately, and enable or disable it through the bearer API. A global
Server Admin API token is required for scheduler operations. Task history is
returned newest first with `page` (default `1`) and `limit` (default `50`,
maximum `100`).

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/{api_version}/server/{admin_path}/scheduler` | List registered tasks and current execution state. |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/scheduler/{id}` | Read a task or update its `schedule` using JSON. |
| POST | `/api/{api_version}/server/{admin_path}/scheduler/{id}/run` | Start a task immediately without waiting for completion. |
| POST | `/api/{api_version}/server/{admin_path}/scheduler/{id}/enable` | Enable a task. |
| POST | `/api/{api_version}/server/{admin_path}/scheduler/{id}/disable` | Disable a task. |
| GET | `/api/{api_version}/server/{admin_path}/scheduler/{id}/history` | Read newest-first run history with `page` and `limit` pagination. |

## DNS management and dynamic updates

Server Admins can read and update local dnstap export settings with
`GET`/`PATCH /api/{api_version}/server/{admin_path}/dns/dnstap`. The response
contains `enabled` and `socket`; PATCH accepts either or both fields. The
socket must be a safe basename beneath `{log_dir}`. A global Server Admin API
token is required to update the settings.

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

## Complete REST operation index

The following index lists every non-internal versioned API operation in the
feature-enabled shared registry used by request dispatch, OpenAPI, and
GraphQL. Paths are canonical and include the configured API version prefix.
Direct aliases and non-REST protocol routes are documented in their sections
above.

| Method | Canonical path | Authentication | Required token scope | Operation |
|---|---|---|---|---|
| `DELETE` | `/api/{api_version}/server/{admin_path}/agents/{agent_id}` | Bearer token | — | Remove a managed agent |
| `POST` | `/api/{api_version}/server/{admin_path}/agents/heartbeat` | Bearer token | agent | Report managed agent liveness |
| `GET` | `/api/{api_version}/server/{admin_path}/agents` | Bearer token | — | List managed agents |
| `GET` | `/api/{api_version}/server/{admin_path}/agents/{agent_id}/metrics` | Bearer token | — | Read managed agent metrics |
| `GET` | `/api/{api_version}/server/{admin_path}/agents/policy` | Bearer token | agent | Poll managed agent instructions |
| `GET` | `/api/{api_version}/server/{admin_path}/agents/{agent_id}` | Bearer token | — | Read a managed agent |
| `POST` | `/api/{api_version}/server/{admin_path}/agents/register` | Bearer token | agent | Register a managed agent |
| `POST` | `/api/{api_version}/server/{admin_path}/agents/report` | Bearer token | agent | Submit managed agent metrics |
| `POST` | `/api/{api_version}/server/{admin_path}/agents/signing-key/revoke` | Bearer token | — | Revoke an old agent signing key |
| `POST` | `/api/{api_version}/server/{admin_path}/agents/signing-key/rotate` | Bearer token | — | Rotate the server agent signing key |
| `POST` | `/api/{api_version}/server/{admin_path}/agents` | Bearer token | — | Create an agent credential |
| `POST` | `/api/{api_version}/server/{admin_path}/agents/{agent_id}/token` | Bearer token | — | Rotate an agent credential |
| `PATCH` | `/api/{api_version}/server/{admin_path}/agents/{agent_id}` | Bearer token | — | Update a managed agent |
| `GET` | `/api/{api_version}/server/{admin_path}/announcements` | Bearer token | — | Read public announcements |
| `PATCH` | `/api/{api_version}/server/{admin_path}/announcements` | Bearer token | global | Replace public announcements |
| `POST` | `/api/{api_version}/server/{admin_path}/backup` | Bearer token | global | Create a backup archive |
| `DELETE` | `/api/{api_version}/server/{admin_path}/backup/{id}` | Bearer token | global | Delete a backup archive |
| `GET` | `/api/{api_version}/server/{admin_path}/backup/{id}/download` | Bearer token | — | Download a backup archive |
| `GET` | `/api/{api_version}/server/{admin_path}/backup` | Bearer token | — | List backup archives |
| `GET` | `/api/{api_version}/server/{admin_path}/backup/{id}` | Bearer token | — | Read backup archive details |
| `POST` | `/api/{api_version}/server/{admin_path}/backup/restore` | Bearer token | global | Restore a backup archive |
| `GET` | `/api/{api_version}/server/{admin_path}/backup/settings` | Bearer token | — | Read backup settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/backup/settings` | Bearer token | global | Update backup settings |
| `POST` | `/api/{api_version}/server/{admin_path}/backup/test` | Bearer token | global | Verify backup archives |
| `GET` | `/api/{api_version}/server/{admin_path}/scheduler` | Bearer token | — | List scheduled tasks |
| `GET` | `/api/{api_version}/server/{admin_path}/scheduler/{id}` | Bearer token | — | Get scheduled task |
| `PATCH` | `/api/{api_version}/server/{admin_path}/scheduler/{id}` | Bearer token | global | Update scheduled task |
| `POST` | `/api/{api_version}/server/{admin_path}/scheduler/{id}/run` | Bearer token | global | Run scheduled task |
| `POST` | `/api/{api_version}/server/{admin_path}/scheduler/{id}/enable` | Bearer token | global | Enable scheduled task |
| `POST` | `/api/{api_version}/server/{admin_path}/scheduler/{id}/disable` | Bearer token | global | Disable scheduled task |
| `GET` | `/api/{api_version}/server/{admin_path}/scheduler/{id}/history` | Bearer token | — | Get scheduled task history |
| `GET` | `/api/{api_version}/server/{admin_path}/web` | Bearer token | — | Read web settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/web` | Bearer token | global | Update web settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/dns/dnstap` | Bearer token | global | Update DNS dnstap settings |
| `GET` | `/api/{api_version}/server/{admin_path}/dns/dnstap` | Bearer token | — | Read DNS dnstap settings |
| `GET` | `/api/{api_version}/server/{admin_path}/web/robots` | Bearer token | — | Read robots.txt settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/web/robots` | Bearer token | global | Update robots.txt settings |
| `GET` | `/api/{api_version}/server/{admin_path}/web/robots/preview` | Bearer token | — | Preview robots.txt |
| `GET` | `/api/{api_version}/server/{admin_path}/web/security` | Bearer token | — | Read security.txt settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/web/security` | Bearer token | global | Update security.txt settings |
| `GET` | `/api/{api_version}/server/{admin_path}/web/security/preview` | Bearer token | — | Preview security.txt |
| `GET` | `/api/{api_version}/server/{admin_path}/web/well-known` | Bearer token | — | Read well-known status |
| `GET` | `/api/{api_version}/server/{admin_path}/web/well-known/preview/{name}` | Bearer token | — | Preview a well-known document |
| `GET` | `/api/{api_version}/server/{admin_path}/network/blocklists/check/{ip}` | Bearer token | — | Check an IP against server blocklists |
| `GET` | `/api/{api_version}/server/{admin_path}/network/blocklists` | Bearer token | — | List server blocklist sources |
| `PATCH` | `/api/{api_version}/server/{admin_path}/network/blocklists` | Bearer token | global | Update server blocklist settings |
| `POST` | `/api/{api_version}/server/{admin_path}/network/blocklists/sources` | Bearer token | global | Add a blocklist source |
| `DELETE` | `/api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}` | Bearer token | global | Remove a blocklist source |
| `PATCH` | `/api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}` | Bearer token | global | Update a blocklist source |
| `GET` | `/api/{api_version}/server/{admin_path}/network/blocklists/stats` | Bearer token | — | Read server blocklist statistics |
| `POST` | `/api/{api_version}/server/{admin_path}/network/blocklists/update` | Bearer token | global | Update enabled blocklist sources |
| `POST` | `/api/{api_version}/server/{admin_path}/network/blocklists/update/{id}` | Bearer token | global | Update one blocklist source |
| `GET` | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}/content` | Bearer token | global | Download a published PXE asset for cluster replication |
| `DELETE` | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}` | Bearer token | global | Revoke a PXE boot asset |
| `POST` | `/api/{api_version}/server/{admin_path}/boot-assets/import` | Bearer token | global | Import a PXE boot asset |
| `GET` | `/api/{api_version}/server/{admin_path}/boot-assets` | Bearer token | global | List PXE boot assets |
| `GET` | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}` | Bearer token | global | Read PXE boot asset metadata |
| `POST` | `/api/{api_version}/server/{admin_path}/boot-assets` | Bearer token | global | Upload a PXE boot asset |
| `GET` | `/api/{api_version}/server/{admin_path}/branding` | Bearer token | — | Read server branding settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/branding` | Bearer token | global | Update server branding settings |
| `DELETE` | `/api/{api_version}/server/{admin_path}/dns/client-credentials/{credential_id}` | Bearer token | global | Revoke DNS client credentials |
| `GET` | `/api/{api_version}/server/{admin_path}/dns/client-credentials` | Bearer token | global | List DNS client credential metadata |
| `POST` | `/api/{api_version}/server/{admin_path}/dns/client-credentials` | Bearer token | global | Create DNS client credentials |
| `POST` | `/api/{api_version}/server/{admin_path}/dns/client-credentials/{credential_id}/rotate` | Bearer token | global | Rotate DNS client DoH secret |
| `GET` | `/api/{api_version}/server/{admin_path}/dns/client-groups` | Bearer token | global | List DNS client-group forwarding overrides |
| `PATCH` | `/api/{api_version}/server/{admin_path}/dns/client-groups` | Bearer token | global | Replace DNS client-group forwarding overrides |
| `GET` | `/api/{api_version}/server/{admin_path}/dns/conditional-forwards` | Bearer token | global | List conditional DNS forwarding rules |
| `PATCH` | `/api/{api_version}/server/{admin_path}/dns/conditional-forwards` | Bearer token | global | Replace conditional DNS forwarding rules |
| `DELETE` | `/api/{api_version}/server/{admin_path}/domains/{domain}` | Bearer token | global | Force-delete a custom domain |
| `GET` | `/api/{api_version}/server/{admin_path}/domains/{domain}` | Bearer token | global | Read a custom domain |
| `GET` | `/api/{api_version}/server/{admin_path}/domains` | Bearer token | global | List custom domains |
| `POST` | `/api/{api_version}/server/{admin_path}/domains/{domain}/ssl/renew` | Bearer token | global | Force SSL renewal |
| `POST` | `/api/{api_version}/server/{admin_path}/domains/{domain}/suspend` | Bearer token | global | Suspend a custom domain |
| `POST` | `/api/{api_version}/server/{admin_path}/domains/{domain}/unsuspend` | Bearer token | global | Unsuspend a custom domain |
| `GET` | `/api/{api_version}/server/{admin_path}/network/i2p` | Bearer token | — | Read I2P provider settings and status |
| `PATCH` | `/api/{api_version}/server/{admin_path}/network/i2p` | Bearer token | global | Update I2P provider settings |
| `POST` | `/api/{api_version}/server/{admin_path}/network/i2p/regenerate` | Bearer token | global | Regenerate the I2P destination |
| `POST` | `/api/{api_version}/server/{admin_path}/network/i2p/restart` | Bearer token | global | Restart the I2P provider |
| `POST` | `/api/{api_version}/server/{admin_path}/network/i2p/validate` | Bearer token | — | Validate I2P settings |
| `GET` | `/api/{api_version}/server/{admin_path}/network/geoip` | Bearer token | — | Read server GeoIP settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/network/geoip` | Bearer token | global | Update server GeoIP policy |
| `POST` | `/api/{api_version}/server/{admin_path}/network/geoip/update` | Bearer token | global | Refresh GeoIP databases |
| `GET` | `/api/{api_version}/server/{admin_path}/nodes` | Bearer token | global | List cluster nodes |
| `GET` | `/api/{api_version}/server/{admin_path}/nodes/{node}` | Bearer token | global | Read cluster node details |
| `GET` | `/api/{api_version}/server/{admin_path}/nodes/settings` | Bearer token | global | Get this node's identity settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/nodes/settings` | Bearer token | global | Update this node's identity settings |
| `POST` | `/api/{api_version}/server/{admin_path}/nodes/tokens` | Bearer token | — | Create cluster join token |
| `GET` | `/api/{api_version}/server/{admin_path}/pages/about` | Bearer token | — | Read About page content |
| `PATCH` | `/api/{api_version}/server/{admin_path}/pages/about` | Bearer token | global | Update About page content |
| `GET` | `/api/{api_version}/server/{admin_path}/pages/contact` | Bearer token | — | Read contact form settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/pages/contact` | Bearer token | global | Update contact form settings |
| `GET` | `/api/{api_version}/server/{admin_path}/pages/help` | Bearer token | — | Read project MCP help content |
| `PATCH` | `/api/{api_version}/server/{admin_path}/pages/help` | Bearer token | global | Update project MCP help content |
| `GET` | `/api/{api_version}/server/{admin_path}/pages` | Bearer token | — | Read public page settings |
| `POST` | `/api/{api_version}/server/{admin_path}/pages/{page}/preview` | Bearer token | global | Preview public page content |
| `GET` | `/api/{api_version}/server/{admin_path}/pages/privacy` | Bearer token | — | Read Privacy page content |
| `PATCH` | `/api/{api_version}/server/{admin_path}/pages/privacy` | Bearer token | global | Update Privacy page content |
| `DELETE` | `/api/{api_version}/server/{admin_path}/pages/{page}` | Bearer token | global | Reset a public page to its default |
| `GET` | `/api/{api_version}/server/{admin_path}/pages/terms` | Bearer token | — | Read Terms page content |
| `PATCH` | `/api/{api_version}/server/{admin_path}/pages/terms` | Bearer token | global | Update Terms page content |
| `GET` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security` | Bearer token | — | Read admin MFA status |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/register` | Bearer token | — | Complete admin passkey enrollment |
| `PATCH` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}` | Bearer token | — | Rename an admin passkey |
| `DELETE` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}` | Bearer token | — | Revoke an admin passkey |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/setup` | Bearer token | — | Start admin passkey enrollment |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack` | Bearer token | — | Acknowledge admin recovery keys |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/disable` | Bearer token | — | Disable admin TOTP |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys` | Bearer token | — | Regenerate admin recovery keys |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/setup` | Bearer token | — | Start admin TOTP enrollment |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/verify` | Bearer token | — | Verify admin TOTP enrollment |
| `GET` | `/api/{api_version}/server/{admin_path}/security/allowlist/check/{ip}` | Bearer token | — | Check an IP against the allowlist |
| `POST` | `/api/{api_version}/server/{admin_path}/security/allowlist` | Bearer token | global | Add an IP address or CIDR to the allowlist |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/allowlist/{id}` | Bearer token | global | Remove an allowlist entry |
| `GET` | `/api/{api_version}/server/{admin_path}/security/allowlist` | Bearer token | — | List allowlisted IP addresses and CIDRs |
| `POST` | `/api/{api_version}/server/{admin_path}/security/auth/ldap/providers/{provider}/test` | Bearer token | global | Test an LDAP provider |
| `POST` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/bulk` | Bearer token | global | Unblock multiple IP addresses or CIDRs |
| `POST` | `/api/{api_version}/server/{admin_path}/security/blocked-ips` | Bearer token | global | Block an IP address or CIDR |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Bearer token | global | Unblock an IP address or CIDR |
| `GET` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/export` | Bearer token | — | Export blocked IP records |
| `GET` | `/api/{api_version}/server/{admin_path}/security/blocked-ips` | Bearer token | — | List blocked IP addresses |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/expired` | Bearer token | global | Purge expired IP blocks |
| `GET` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Bearer token | — | Read a blocked IP address or CIDR |
| `PATCH` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Bearer token | global | Extend or make a block permanent |
| `GET` | `/api/{api_version}/server/{admin_path}/security/locked-accounts` | Bearer token | — | List locked accounts |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Bearer token | global | Unlock an account |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/policy` | Bearer token | global | Reset disclosure policy |
| `GET` | `/api/{api_version}/server/{admin_path}/security/policy` | Bearer token | — | Read disclosure policy |
| `PUT` | `/api/{api_version}/server/{admin_path}/security/policy` | Bearer token | global | Replace disclosure policy |
| `GET` | `/api/{api_version}/server/{admin_path}/security/report-settings` | Bearer token | — | Read browser report settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/security/report-settings` | Bearer token | global | Update browser report settings |
| `GET` | `/api/{api_version}/server/{admin_path}/security/settings` | Bearer token | — | Read server security settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/security/settings` | Bearer token | global | Update server security settings |
| `GET` | `/api/{api_version}/server/{admin_path}/tftp/access` | Bearer token | global | Read TFTP access policy |
| `PATCH` | `/api/{api_version}/server/{admin_path}/tftp/access` | Bearer token | global | Update TFTP access policy |
| `POST` | `/api/{api_version}/server/{admin_path}/updates/apply` | Bearer token | global | Apply a server update |
| `POST` | `/api/{api_version}/server/{admin_path}/updates/check` | Bearer token | global | Check for server updates |
| `GET` | `/api/{api_version}/server/{admin_path}/updates` | Bearer token | — | Read server update settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/updates` | Bearer token | global | Update server update settings |
| `GET` | `/api/{api_version}/server/{admin_path}/url/settings` | Bearer token | — | Read URL settings |
| `PATCH` | `/api/{api_version}/server/{admin_path}/url/settings` | Bearer token | global | Update URL settings |
| `POST` | `/api/{api_version}/server/{admin_path}/users` | Bearer token | — | Create user account |
| `GET` | `/api/{api_version}/server/{admin_path}/users` | Bearer token | global | List regular users |
| `POST` | `/api/{api_version}/server/auth/passkey/primary/challenge` | Public | — | Start primary Server Admin passkey sign-in |
| `POST` | `/api/{api_version}/server/auth/passkey/primary/verify` | Public | — | Complete primary Server Admin passkey sign-in |
| `GET` | `/api/{api_version}/server/cluster/identity` | Bearer token | — | Get automated cluster identity |
| `GET` | `/api/{api_version}/data/{dataset}/{key}` | Public | — | Read a published dataset entry |
| `GET` | `/api/{api_version}/data/{dataset}/search` | Public | — | Search a published dataset |
| `POST` | `/api/{api_version}/ddns/update` | Bearer token | — | Update a dynamic DNS host |
| `GET` | `/api/{api_version}/orgs/{slug}/agents/agent/binaries/{filename}` | Bearer token | agent | Download a verified organization agent binary |
| `POST` | `/api/{api_version}/orgs/{slug}/agents` | Bearer token | — | Enroll organization agent |
| `DELETE` | `/api/{api_version}/orgs/{slug}/agents/{agent_id}` | Bearer token | — | Revoke organization agent |
| `POST` | `/api/{api_version}/orgs/{slug}/agents/heartbeat` | Bearer token | — | Report organization agent liveness |
| `GET` | `/api/{api_version}/orgs/{slug}/agents` | Bearer token | — | List organization agents |
| `GET` | `/api/{api_version}/orgs/{slug}/agents/{agent_id}/metrics` | Bearer token | — | Read organization agent metrics |
| `GET` | `/api/{api_version}/orgs/{slug}/agents/policy` | Bearer token | — | Poll organization agent instructions |
| `GET` | `/api/{api_version}/orgs/{slug}/agents/{agent_id}` | Bearer token | — | Read organization agent |
| `POST` | `/api/{api_version}/orgs/{slug}/agents/register` | Bearer token | — | Register organization agent |
| `POST` | `/api/{api_version}/orgs/{slug}/agents/report` | Bearer token | — | Submit organization agent metrics |
| `POST` | `/api/{api_version}/orgs/{slug}/agents/{agent_id}/token` | Bearer token | — | Rotate organization agent credential |
| `PATCH` | `/api/{api_version}/orgs/{slug}/agents/{agent_id}` | Bearer token | — | Update organization agent assignments |
| `GET` | `/api/{api_version}/orgs/{slug}/analytics` | Bearer token | — | Read organization DNS analytics |
| `GET` | `/api/{api_version}/orgs/{slug}/audit` | Bearer token | — | Read the audit log |
| `GET` | `/api/{api_version}/orgs/{slug}/avatar` | Public | — | Read visible organization avatar settings |
| `DELETE` | `/api/{api_version}/orgs/{slug}/avatar` | Bearer token | — | Reset organization avatar to Gravatar |
| `PATCH` | `/api/{api_version}/orgs/{slug}/avatar` | Bearer token | — | Select organization avatar source |
| `POST` | `/api/{api_version}/orgs/{slug}/avatar` | Bearer token | — | Upload organization avatar |
| `POST` | `/api/{api_version}/orgs/{slug}/blocklists` | Bearer token | — | Subscribe to organization blocklist |
| `DELETE` | `/api/{api_version}/orgs/{slug}/blocklists/{list_id}` | Bearer token | — | Unsubscribe from organization blocklist |
| `GET` | `/api/{api_version}/orgs/{slug}/blocklists` | Bearer token | — | List organization blocklists |
| `GET` | `/api/{api_version}/orgs/{slug}/blocklists/{list_id}` | Bearer token | — | Read organization blocklist |
| `PATCH` | `/api/{api_version}/orgs/{slug}/blocklists/{list_id}` | Bearer token | — | Update organization blocklist |
| `POST` | `/api/{api_version}/orgs/{slug}/boot-profiles` | Bearer token | — | Create organization boot profile |
| `DELETE` | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Bearer token | — | Delete organization boot profile |
| `GET` | `/api/{api_version}/orgs/{slug}/boot-profiles` | Bearer token | — | List organization boot profiles |
| `GET` | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Bearer token | — | Read organization boot profile |
| `PATCH` | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Bearer token | — | Update organization boot profile |
| `POST` | `/api/{api_version}/orgs` | Signed-in session | — | Create an organization |
| `POST` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records` | Bearer token | — | Create dataset entry |
| `DELETE` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}` | Bearer token | — | Delete dataset entry |
| `GET` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records` | Bearer token | — | List dataset entries |
| `GET` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}` | Bearer token | — | Read dataset entry |
| `PATCH` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}` | Bearer token | — | Update dataset entry |
| `POST` | `/api/{api_version}/orgs/{slug}/data-zones` | Bearer token | — | Publish organization dataset |
| `DELETE` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}` | Bearer token | — | Unpublish organization dataset |
| `GET` | `/api/{api_version}/orgs/{slug}/data-zones` | Bearer token | — | List organization datasets |
| `GET` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}` | Bearer token | — | Read organization dataset |
| `PATCH` | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}` | Bearer token | — | Update organization dataset |
| `POST` | `/api/{api_version}/orgs/{slug}/ddns/hosts` | Bearer token | — | Create a dynamic DNS host |
| `DELETE` | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Bearer token | — | Delete a dynamic DNS host |
| `GET` | `/api/{api_version}/orgs/{slug}/ddns/hosts` | Bearer token | — | List dynamic DNS hosts |
| `GET` | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Bearer token | — | Read a dynamic DNS host |
| `PATCH` | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Bearer token | — | Update dynamic DNS host settings |
| `DELETE` | `/api/{api_version}/orgs/{slug}` | Bearer token | — | Delete an organization |
| `GET` | `/api/{api_version}/orgs/{slug}/dhcp/leases` | Bearer token | — | List organization DHCP leases |
| `POST` | `/api/{api_version}/orgs/{slug}/dhcp/leases/{lease_id}/release` | Bearer token | — | Release an organization DHCP lease |
| `POST` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations` | Bearer token | — | Create a DHCP reservation |
| `DELETE` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}` | Bearer token | — | Delete a DHCP reservation |
| `GET` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations` | Bearer token | — | List DHCP reservations |
| `PATCH` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}` | Bearer token | — | Update a DHCP reservation |
| `POST` | `/api/{api_version}/orgs/{slug}/dhcp/scopes` | Bearer token | — | Create an organization DHCP scope |
| `DELETE` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Bearer token | — | Delete an organization DHCP scope |
| `GET` | `/api/{api_version}/orgs/{slug}/dhcp/scopes` | Bearer token | — | List organization DHCP scopes |
| `GET` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Bearer token | — | Read an organization DHCP scope |
| `PATCH` | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Bearer token | — | Update an organization DHCP scope |
| `GET` | `/api/{api_version}/orgs/{slug}/domains` | Bearer token | — | List custom domains |
| `POST` | `/api/{api_version}/orgs/{slug}/domains` | Bearer token | — | Claim a custom domain |
| `GET` | `/api/{api_version}/orgs/{slug}/domains/{domain}/dns` | Bearer token | — | Read DNS instructions |
| `GET` | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Bearer token | — | Read a custom domain |
| `DELETE` | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Bearer token | — | Release a custom domain |
| `GET` | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl` | Bearer token | — | Read SSL status |
| `POST` | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl` | Bearer token | — | Configure custom-domain SSL |
| `POST` | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl/renew` | Bearer token | — | Renew custom-domain SSL |
| `PATCH` | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Bearer token | — | Change what a domain fronts |
| `POST` | `/api/{api_version}/orgs/{slug}/domains/{domain}/verify` | Bearer token | — | Prove ownership of a domain |
| `POST` | `/api/{api_version}/orgs/{slug}/git-sync/push` | Bearer token | — | Push organization zones to Git |
| `GET` | `/api/{api_version}/orgs/{slug}/git-sync` | Bearer token | — | Read organization Git sync state |
| `PATCH` | `/api/{api_version}/orgs/{slug}/git-sync` | Bearer token | — | Configure organization Git sync |
| `POST` | `/api/{api_version}/orgs/{slug}/keys/gss-tsig` | Bearer token | — | Create a GSS-TSIG identity |
| `DELETE` | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Bearer token | — | Revoke GSS-TSIG identity |
| `GET` | `/api/{api_version}/orgs/{slug}/keys/gss-tsig` | Bearer token | — | List GSS-TSIG identity metadata |
| `GET` | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Bearer token | — | Read GSS-TSIG identity metadata |
| `PATCH` | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Bearer token | — | Update GSS-TSIG identity |
| `GET` | `/api/{api_version}/orgs/{slug}/invites` | Bearer token | — | List invitations |
| `POST` | `/api/{api_version}/orgs/{slug}/invites` | Bearer token | — | Issue an invitation |
| `DELETE` | `/api/{api_version}/orgs/{slug}/invites/{invite_id}` | Bearer token | — | Revoke an invitation |
| `GET` | `/api/{api_version}/orgs` | Bearer token | — | List organizations |
| `GET` | `/api/{api_version}/orgs/{slug}/members` | Bearer token | — | List members |
| `DELETE` | `/api/{api_version}/orgs/{slug}/members/{member_id}` | Bearer token | — | Remove a member |
| `PATCH` | `/api/{api_version}/orgs/{slug}/members/{member_id}` | Bearer token | — | Change a member's role |
| `POST` | `/api/{api_version}/orgs/{slug}/policies` | Bearer token | — | Create organization DNS policy |
| `DELETE` | `/api/{api_version}/orgs/{slug}/policies/{policy_id}` | Bearer token | — | Delete organization DNS policy |
| `GET` | `/api/{api_version}/orgs/{slug}/policies` | Bearer token | — | List organization DNS policies |
| `GET` | `/api/{api_version}/orgs/{slug}/policies/{policy_id}` | Bearer token | — | Read organization DNS policy |
| `PATCH` | `/api/{api_version}/orgs/{slug}/policies/{policy_id}` | Bearer token | — | Update organization DNS policy |
| `GET` | `/api/{api_version}/orgs/{slug}` | Bearer token | — | Read an organization |
| `GET` | `/api/{api_version}/orgs/{slug}/security/sessions` | Bearer token | — | List organization sessions |
| `DELETE` | `/api/{api_version}/orgs/{slug}/security/sessions/{session_id}` | Bearer token | — | End an organization session |
| `GET` | `/api/{api_version}/orgs/{slug}/settings` | Bearer token | — | Read organization settings |
| `PATCH` | `/api/{api_version}/orgs/{slug}/settings` | Bearer token | — | Write organization settings |
| `POST` | `/api/{api_version}/orgs/{slug}/keys/sig0` | Bearer token | — | Register SIG(0) identity |
| `DELETE` | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Bearer token | — | Revoke SIG(0) identity |
| `GET` | `/api/{api_version}/orgs/{slug}/keys/sig0` | Bearer token | — | List SIG(0) identities |
| `GET` | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Bearer token | — | Read SIG(0) identity |
| `PATCH` | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Bearer token | — | Update SIG(0) identity |
| `GET` | `/api/{api_version}/orgs/{slug}/tokens` | Bearer token | — | List organization tokens |
| `POST` | `/api/{api_version}/orgs/{slug}/tokens` | Bearer token | — | Create an organization token |
| `GET` | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` | Bearer token | — | Read an organization token |
| `DELETE` | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` | Bearer token | — | Revoke an organization token |
| `POST` | `/api/{api_version}/orgs/{slug}/tokens/{token_id}/rotate` | Bearer token | — | Rotate an organization token |
| `POST` | `/api/{api_version}/orgs/{slug}/transfer` | Bearer token | — | Transfer ownership |
| `POST` | `/api/{api_version}/orgs/{slug}/keys/tsig` | Bearer token | — | Create a TSIG key |
| `DELETE` | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Bearer token | — | Revoke TSIG key |
| `GET` | `/api/{api_version}/orgs/{slug}/keys/tsig` | Bearer token | — | List TSIG key metadata |
| `GET` | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Bearer token | — | Read TSIG key metadata |
| `PATCH` | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Bearer token | — | Update TSIG key |
| `PATCH` | `/api/{api_version}/orgs/{slug}` | Bearer token | — | Update an organization profile |
| `POST` | `/api/{api_version}/orgs/{slug}/zone-templates` | Bearer token | — | Create zone template |
| `DELETE` | `/api/{api_version}/orgs/{slug}/zone-templates/{template_id}` | Bearer token | — | Delete zone template |
| `GET` | `/api/{api_version}/orgs/{slug}/zone-templates` | Bearer token | — | List zone templates |
| `GET` | `/api/{api_version}/orgs/{slug}/zone-templates/{template_id}` | Bearer token | — | Read zone template |
| `PATCH` | `/api/{api_version}/orgs/{slug}/zone-templates/{template_id}` | Bearer token | — | Update zone template |
| `POST` | `/api/{api_version}/orgs/{slug}/zones` | Bearer token | — | Create a DNS zone |
| `DELETE` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Bearer token | — | Delete a DNS zone |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys` | Bearer token | — | Generate a DNSSEC key |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys` | Bearer token | — | List public DNSSEC keys |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys/{key_id}/rotate` | Bearer token | — | Start DNSSEC key rotation |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec` | Bearer token | — | Read zone DNSSEC status |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/rollovers` | Bearer token | — | Schedule a DNSSEC key rollover |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/export` | Bearer token | — | Export a DNS zone |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/grants` | Bearer token | — | Grant a member access to one zone |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/history` | Bearer token | — | List zone history |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/history/{version_id}` | Bearer token | — | Read zone version |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/history/{version_id}/restore` | Bearer token | — | Restore zone version |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/import` | Bearer token | — | Import a BIND zone |
| `GET` | `/api/{api_version}/orgs/{slug}/zones` | Bearer token | — | List organization zones |
| `POST` | `/api/{api_version}/orgs/{slug}/zone-migrations/apply` | Bearer token | — | Apply a live BIND migration |
| `POST` | `/api/{api_version}/orgs/{slug}/zone-migrations/axfr-preview` | Bearer token | — | Preview a live BIND zone transfer |
| `POST` | `/api/{api_version}/orgs/{slug}/zone-migrations/live-preview` | Bearer token | — | Preview a live BIND migration |
| `POST` | `/api/{api_version}/orgs/{slug}/zone-migrations/preview` | Bearer token | — | Preview BIND migration |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/query-log` | Bearer token | — | Read zone query summaries |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Bearer token | — | Read a DNS zone |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records` | Bearer token | — | Create a zone record |
| `DELETE` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Bearer token | — | Delete a zone record |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records` | Bearer token | — | List zone records |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Bearer token | — | Read a zone record |
| `PATCH` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Bearer token | — | Update a zone record |
| `DELETE` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/grants/{member_id}` | Bearer token | — | Withdraw a member's zone access |
| `GET` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/transfers` | Bearer token | — | Read zone transfer status |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/transfers/notify` | Bearer token | — | Notify zone secondaries |
| `PATCH` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Bearer token | — | Update zone settings |
| `POST` | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/verification` | Bearer token | — | Verify DNS zone ownership |
| `GET` | `/api/{api_version}/server/about` | Public | — | Read public About content |
| `GET` | `/api/{api_version}/agent/binaries/{filename}` | Bearer token | — | Download a verified agent binary |
| `GET` | `/api/{api_version}/server/auth/check` | Bearer token | — | Check bearer token |
| `POST` | `/api/{api_version}/server/auth/ldap/{provider}/exchange` | Public | — | Exchange LDAP onboarding |
| `POST` | `/api/{api_version}/server/auth/ldap/{provider}` | Public | — | Sign in with LDAP |
| `GET` | `/api/{api_version}/server/auth/ldap` | Public | — | List enabled LDAP providers |
| `POST` | `/api/{api_version}/server/auth/oidc/{provider}/callback` | Public | — | Exchange native OIDC login |
| `GET` | `/api/{api_version}/server/auth/oidc/{provider}` | Public | — | Begin native OIDC login |
| `POST` | `/api/{api_version}/server/auth/saml/{provider}/slo` | Bearer token | — | Sign out of SAML |
| `GET` | `/api/{api_version}/server/auth/saml/{provider}/metadata` | Public | — | Read SAML SP metadata |
| `POST` | `/api/{api_version}/server/auth/saml/{provider}/exchange` | Public | — | Exchange native SAML login |
| `GET` | `/api/{api_version}/server/auth/saml/{provider}` | Public | — | Begin native SAML login |
| `GET` | `/api/{api_version}/server/auth/saml` | Public | — | List enabled SAML providers |
| `GET` | `/api/{api_version}/cli/binaries/{filename}` | Public | — | Download a verified CLI binary |
| `GET` | `/api/{api_version}/server/dpo` | Public | — | Read public DPO contact |
| `GET` | `/api/{api_version}/server/healthz` | Public | — | Health check |
| `GET` | `/api/{api_version}/server/help` | Public | — | Read public Help content |
| `GET` | `/api/{api_version}/server/help/mcp` | Public | — | MCP connection help |
| `GET` | `/api/{api_version}/server/preferences` | Public | — | Read guest preferences |
| `GET` | `/api/{api_version}/server/preferences/sync` | Public | — | Export guest preferences |
| `GET` | `/api/{api_version}/server/preferences/sync/import` | Public | — | Import guest preferences |
| `GET` | `/api/{api_version}/server/preferences/tokens` | Bearer token | — | List API tokens in Preferences |
| `POST` | `/api/{api_version}/server/preferences` | Public | — | Save guest preferences |
| `GET` | `/api/{api_version}/server/privacy` | Public | — | Read public privacy settings |
| `GET` | `/api/{api_version}/server/security` | Public | — | Read public security reporting details |
| `GET` | `/api/{api_version}/server/security/policy` | Public | — | Read disclosure policy |
| `GET` | `/api/{api_version}/server/security/report-received` | Public | — | Read security report receipt |
| `GET` | `/api/{api_version}/server/security/thanks` | Public | — | Read security acknowledgments |
| `GET` | `/api/{api_version}/server/terms` | Public | — | Read public Terms of Service |
| `POST` | `/api/{api_version}/server/auth/activate/{token}` | Public | — | Complete account activation |
| `GET` | `/api/{api_version}/server/auth/activate/{token}` | Public | — | Validate account activation |
| `GET` | `/api/{api_version}/users/agents/agent/binaries/{filename}` | Bearer token | — | Download a verified user agent binary |
| `POST` | `/api/{api_version}/users/agents` | Bearer token | — | Enroll a personal agent |
| `DELETE` | `/api/{api_version}/users/agents/{agent_id}` | Bearer token | — | Revoke personal agent |
| `POST` | `/api/{api_version}/users/agents/heartbeat` | Bearer token | — | Report personal agent liveness |
| `GET` | `/api/{api_version}/users/agents` | Bearer token | — | List personal agents |
| `GET` | `/api/{api_version}/users/agents/{agent_id}/metrics` | Bearer token | — | Read personal agent metrics |
| `GET` | `/api/{api_version}/users/agents/policy` | Bearer token | — | Poll personal agent instructions |
| `GET` | `/api/{api_version}/users/agents/{agent_id}` | Bearer token | — | Read personal agent |
| `POST` | `/api/{api_version}/users/agents/register` | Bearer token | — | Register personal agent |
| `POST` | `/api/{api_version}/users/agents/report` | Bearer token | — | Submit personal agent metrics |
| `POST` | `/api/{api_version}/users/agents/{agent_id}/token` | Bearer token | — | Rotate personal agent credential |
| `PATCH` | `/api/{api_version}/users/agents/{agent_id}` | Bearer token | — | Update personal agent assignments |
| `GET` | `/api/{api_version}/users/avatar` | Bearer token | — | Read current avatar settings |
| `DELETE` | `/api/{api_version}/users/avatar` | Bearer token | — | Reset current avatar to Gravatar |
| `PATCH` | `/api/{api_version}/users/avatar` | Bearer token | — | Select current avatar source |
| `POST` | `/api/{api_version}/users/avatar` | Bearer token | — | Upload current avatar |
| `POST` | `/api/{api_version}/users/consents/import` | Bearer token | — | Import current browser consent choices |
| `GET` | `/api/{api_version}/users/consents` | Bearer token | — | Read account consent history |
| `PATCH` | `/api/{api_version}/users/consents` | Bearer token | — | Append account consent choices |
| `POST` | `/api/{api_version}/users/data/delete/{request_id}/cancel` | Bearer token | — | Cancel queued account deletion |
| `POST` | `/api/{api_version}/users/data/delete` | Bearer token | — | Request account deletion |
| `GET` | `/api/{api_version}/users/data/export/{export_id}` | Bearer token | — | Download a ready personal data export |
| `POST` | `/api/{api_version}/users/data/export` | Bearer token | — | Request a personal data export |
| `GET` | `/api/{api_version}/users/data/requests/{request_id}` | Bearer token | — | Read personal data-request status |
| `GET` | `/api/{api_version}/users/domains` | Bearer token | — | List custom domains |
| `POST` | `/api/{api_version}/users/domains` | Bearer token | — | Claim a custom domain |
| `GET` | `/api/{api_version}/users/domains/{domain}/dns` | Bearer token | — | Read DNS instructions |
| `GET` | `/api/{api_version}/users/domains/{domain}` | Bearer token | — | Read a custom domain |
| `DELETE` | `/api/{api_version}/users/domains/{domain}` | Bearer token | — | Release a custom domain |
| `GET` | `/api/{api_version}/users/domains/{domain}/ssl` | Bearer token | — | Read SSL status |
| `POST` | `/api/{api_version}/users/domains/{domain}/ssl` | Bearer token | — | Configure custom-domain SSL |
| `POST` | `/api/{api_version}/users/domains/{domain}/ssl/renew` | Bearer token | — | Renew custom-domain SSL |
| `POST` | `/api/{api_version}/users/domains/{domain}/verify` | Bearer token | — | Verify a custom domain |
| `POST` | `/api/{api_version}/users/security/email` | Signed-in session | — | Start email verification |
| `POST` | `/api/{api_version}/server/auth/verify` | Public | — | Verify an email address |
| `GET` | `/api/{api_version}/server/auth/verify/{code}` | Public | — | Read email verification form descriptor |
| `POST` | `/api/{api_version}/users/invites/{code}` | Signed-in session | — | Accept an invitation |
| `POST` | `/api/{api_version}/server/auth/login` | Public | — | Sign in |
| `GET` | `/api/{api_version}/server/auth/login` | Public | — | Read sign-in form descriptor |
| `POST` | `/api/{api_version}/server/auth/recovery/use` | Public | — | Complete sign-in with a recovery key |
| `POST` | `/api/{api_version}/server/auth/logout` | Signed-in session | — | Sign out |
| `GET` | `/api/{api_version}/users` | Bearer token | — | Read the signed-in account |
| `GET` | `/api/{api_version}/users/notifications` | Bearer token | — | List notifications |
| `DELETE` | `/api/{api_version}/users/notifications` | Bearer token | — | Clear notifications |
| `GET` | `/api/{api_version}/users/notifications/preferences` | Bearer token | — | Read notification preferences |
| `PATCH` | `/api/{api_version}/users/notifications/preferences` | Bearer token | — | Update notification preferences |
| `POST` | `/api/{api_version}/users/notifications/{notification_id}/read` | Bearer token | — | Mark notification read |
| `POST` | `/api/{api_version}/users/notifications/read-all` | Bearer token | — | Mark all notifications read |
| `POST` | `/api/{api_version}/server/auth/passkey/challenge` | Public | — | Start passkey sign-in verification |
| `POST` | `/api/{api_version}/server/auth/passkey/verify` | Public | — | Complete sign-in with a passkey |
| `GET` | `/api/{api_version}/users/security/passkeys` | Signed-in session | — | List active passkeys |
| `DELETE` | `/api/{api_version}/users/security/passkeys/{passkey_id}` | Signed-in session | — | Revoke a passkey |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/complete` | Signed-in session | — | Complete passkey registration |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/start` | Signed-in session | — | Start passkey registration |
| `POST` | `/api/{api_version}/users/security/password` | Signed-in session | — | Change the password |
| `POST` | `/api/{api_version}/server/auth/password/change-required` | Bearer token | — | Complete a required password change |
| `POST` | `/api/{api_version}/server/auth/password/forgot` | Public | — | Request a password reset |
| `GET` | `/api/{api_version}/server/auth/password/forgot` | Public | — | Read password-reset request form descriptor |
| `POST` | `/api/{api_version}/server/auth/password/reset` | Public | — | Reset a password |
| `GET` | `/api/{api_version}/server/auth/password/reset` | Public | — | Read password-reset form descriptor |
| `GET` | `/api/{api_version}/users/settings` | Bearer token | — | Read preferences |
| `PATCH` | `/api/{api_version}/users/settings` | Bearer token | — | Write preferences |
| `GET` | `/api/{api_version}/users/{username}` | Public | — | Read a public profile |
| `PATCH` | `/api/{api_version}/users` | Bearer token | — | Update the signed-in account |
| `POST` | `/api/{api_version}/users/reauthenticate` | Bearer token | — | Verify account identity |
| `POST` | `/api/{api_version}/users/reauthenticate/passkey/challenge` | Bearer token | — | Start reauthentication with a passkey |
| `POST` | `/api/{api_version}/users/security/recovery/regenerate` | Signed-in session | — | Regenerate recovery keys |
| `POST` | `/api/{api_version}/server/auth/register` | Public | — | Register an account |
| `GET` | `/api/{api_version}/server/auth/register` | Public | — | Read registration form descriptor |
| `POST` | `/api/{api_version}/server/auth/invite/user/{code}` | Public | — | Register from an invitation link |
| `GET` | `/api/{api_version}/server/auth/invite/user/{code}` | Public | — | Read invitation registration form descriptor |
| `GET` | `/api/{api_version}/users/security` | Bearer token | — | Summarize authentication state |
| `GET` | `/api/{api_version}/users/security/sessions` | Bearer token | — | List sessions |
| `DELETE` | `/api/{api_version}/users/security/sessions/{session_id}` | Bearer token | — | End a session |
| `GET` | `/api/{api_version}/users/tokens` | Bearer token | — | List API tokens |
| `GET` | `/api/{api_version}/users/tokens/{token_id}` | Bearer token | — | Read an API token record |
| `POST` | `/api/{api_version}/users/tokens` | Signed-in session | — | Issue an API token |
| `DELETE` | `/api/{api_version}/users/tokens/{token_id}` | Signed-in session | — | Revoke an API token |
| `POST` | `/api/{api_version}/users/tokens/{token_id}/rotate` | Signed-in session | — | Rotate an API token |
| `POST` | `/api/{api_version}/users/security/recovery-keys/ack` | Signed-in session | — | Acknowledge saved recovery keys |
| `POST` | `/api/{api_version}/server/auth/2fa` | Public | — | Answer a second-factor challenge |
| `POST` | `/api/{api_version}/users/security/2fa/verify` | Signed-in session | — | Confirm second-factor enrollment |
| `POST` | `/api/{api_version}/users/security/2fa/disable` | Signed-in session | — | Remove the second factor |
| `POST` | `/api/{api_version}/users/security/2fa/start` | Signed-in session | — | Begin second-factor enrollment |
