# Admin Panel

## Access

The admin panel is isolated under `/server/{admin_path}` — the path
segment defaults to `administration` and is configurable through the merged
configuration in `server.yml` or a `server.d/` drop-in.

The path segment must be 2–32 lowercase letters, numbers, or interior
hyphens. Server routes such as `api`, `health`, `about`, `privacy`,
`security`, and `preferences` are reserved; invalid configuration falls back
to `administration`.

On first run, redxt prints a one-time setup token to an interactive operator
terminal and stores only its SHA-256 hash in the owner-only
`{config_dir}/setup_token.txt` file. In privileged service mode, the hash file
is owned by the service account so the dropped-privilege server can validate
the token. If no terminal is available, root can rotate the pending token
with `redxt --maintenance setup-token` from an interactive terminal; rotation
keeps the hash readable only by the service account. The file is removed after
setup completes. Redxt serves
the six-step, server-rendered setup wizard at
`/server/{admin_path}/setup`. The wizard works without JavaScript, resumes
from durable progress, and creates the Primary Admin only when setup finishes.
Its API calls use
`/api/{api_version}/server/{admin_path}/setup` and send the setup token only
as a Bearer credential. The API supports status and verification, pending
admin creation, one-time API-token disclosure, server configuration,
backup-password and optional TOTP enrollment, optional services, and setup
completion. TOTP recovery keys are disclosed once and must be acknowledged
before setup can finish. Setup completion activates the admin and API token.
The server also creates the
operator API token (`server.token`) and prints that credential once. The
operator token is stored in `secrets.yml`, never in `server.yml` or the
database. Completing the wizard creates the **Primary Admin** account, which
cannot be deleted.
The setup form defaults the username to `steward`; operators may choose
another name that passes the same checks.
Admin usernames must pass the shared reserved-name and route-collision
checks. The additional blocklist used for Regular User usernames does not
apply to Server Admins; a reserved or conflicting setup name receives the
same generic conflict response as another name collision.

Sign-in for admins and regular users happens through the server-rendered
login form at `/server/auth/login` (`GET` renders the form, `POST`
authenticates and starts a session). Admin sessions have a 30-day absolute
lifetime, matching the server admin session policy in AI.md PART 17.
Admins can also use a registered passkey for primary sign-in from this shared
page; the browser completes a discoverable WebAuthn assertion and receives a
normal admin session.

## Available pages

Admin pages show a breadcrumb trail built from the current route. It starts
with a Dashboard link, then the first admin section and the current page. The
section links to its canonical page when one is registered. A personal admin
page uses the administrator name as plain text between Dashboard and the page.

The current admin panel provides the dashboard, server settings at
`/server/{admin_path}/settings`, URL detection settings at
`/server/{admin_path}/url`, application name and tagline settings, and
editable SSL/TLS and ACME settings at
`/server/{admin_path}/ssl`, Tor hidden-service controls at
`/server/{admin_path}/network/tor`, I2P eepsite status and settings at
`/server/{admin_path}/network/i2p`, branding and SEO controls at
`/server/{admin_path}/branding`, announcement banners at
`/server/{admin_path}/announcements`, Server Admin API token management at
`/server/{admin_path}/security/tokens`, server information, theme choice, and
per-admin appearance preferences, scheduler controls, TFTP access controls, log
viewer, email delivery settings, update controls, and logout. Each administrator also has a personal
notification center at `/server/{admin_path}/{admin_username}/notifications`,
with server-rendered history, read controls, and clear confirmation. The Pages area at
`/server/{admin_path}/pages` provides server-rendered editors for About,
Privacy, Terms, and footer branding. Each editor supports save, sanitized
preview, and reset to built-in content; footer content accepts strictly
sanitized HTML. The Pages → Help editor at
`/server/{admin_path}/pages/help` updates the public MCP project guide stored
in `server.pages.help.mcp`; the save updates the file that supplies the key.
The Bearer API provides
page GET/PATCH operations, reset, and sanitizer preview; CAPTCHA secrets are
omitted from every response. See [the API reference](api.md) for methods and
access scopes.

The Web settings page at `/server/{admin_path}/web` controls CORS, the
Clear-Site-Data response switches, and the optional `/healthz` alias. Its
Robots and Security pages edit `robots.txt` and `security.txt`; the Security
expiry uses a date picker, with a blank value keeping the rolling one-year
default. The Well-Known page lists required and optional public files, their
generated, config-backed, or data-directory source, availability, and exact
rendered previews. Unknown well-known paths return `404` without a directory
listing.
### Route directory

All entries are `GET` routes. HTML pages require a Server Admin session, except the first-run Setup Wizard, which uses its one-time setup token. Download routes return attachments. Rows for optional features appear only when those features are enabled. Route placeholders expand according to the owning feature contract.

| Route | Page or download |
|---|---|
| `/server/{admin_path}` | Dashboard |
| `/server/{admin_path}/setup` | Setup Wizard |
| `/server/{admin_path}/settings` | Server Settings |
| `/server/{admin_path}/branding` | Branding |
| `/server/{admin_path}/billing` | Billing |
| `/server/{admin_path}/network` | Network |
| `/server/{admin_path}/privacy` | Privacy |
| `/server/{admin_path}/security` | Security |
| `/server/{admin_path}/security/settings` | Security Settings |
| `/server/{admin_path}/users` | Users |
| `/server/{admin_path}/ssl` | SSL/TLS |
| `/server/{admin_path}/url` | URL Detection |
| `/server/{admin_path}/web` | Web settings index |
| `/server/{admin_path}/web/robots` | Robots policy |
| `/server/{admin_path}/web/security` | Security.txt settings |
| `/server/{admin_path}/web/well-known` | Well-known public files |
| `/server/{admin_path}/scheduler` | Scheduler |
| `/server/{admin_path}/email` | Email |
| `/server/{admin_path}/logs` | Logs |
| `/server/{admin_path}/database` | Database |
| `/server/{admin_path}/security/auth` | Authentication |
| `/server/{admin_path}/security/tokens` | API Tokens |
| `/server/{admin_path}/security/ratelimit` | Rate Limiting |
| `/server/{admin_path}/security/firewall` | Firewall |
| `/server/{admin_path}/security/allowlist` | Allowlist |
| `/server/{admin_path}/network/tor` | Tor |
| `/server/{admin_path}/network/i2p` | I2P |
| `/server/{admin_path}/network/geoip` | GeoIP |
| `/server/{admin_path}/network/blocklists` | Blocklists |
| `/server/{admin_path}/moderation/users` | Users |
| `/server/{admin_path}/moderation/orgs` | Organizations |
| `/server/{admin_path}/moderation/orgs/{slug}` | Organization Detail |
| `/server/{admin_path}/moderation/orgs/new` | New Organization |
| `/server/{admin_path}/moderation/orgs/invites` | Creation Codes |
| `/server/{admin_path}/users/invites` | Invites |
| `/server/{admin_path}/backup` | Backup |
| `/server/{admin_path}/maintenance` | Maintenance |
| `/server/{admin_path}/updates` | Updates |
| `/server/{admin_path}/info` | Server Info |
| `/server/{admin_path}/metrics` | Metrics |
| `/server/{admin_path}/nodes` | Nodes |
| `/server/{admin_path}/nodes/add` | Add Node |
| `/server/{admin_path}/pages` | Content Pages Index |
| `/server/{admin_path}/pages/{page}` | Content Pages |
| `/server/{admin_path}/security/reports` | Security Reports |
| `/server/{admin_path}/security/encryption` | Encryption Key |
| `/server/{admin_path}/security/keypair` | Security Keypair |
| `/server/{admin_path}/security/thanks` | Acknowledgments |
| `/server/{admin_path}/security/policy` | Disclosure Policy |
| `/server/{admin_path}/security/blocked-ips` | Blocked IPs |
| `/server/{admin_path}/security/locked-accounts` | Locked Accounts |
| `/server/{admin_path}/logs/audit` | Audit Log |
| `/server/{admin_path}/compliance` | Compliance |
| `/server/{admin_path}/tracking` | Tracking |
| `/server/{admin_path}/announcements` | Announcements |
| `/server/{admin_path}/footer` | Footer |
| `/server/{admin_path}/notifications` | Notifications |
| `/server/{admin_path}/admins` | Administrators |
| `/server/{admin_path}/security/auth/{kind}` | Identity Providers |
| `/server/{admin_path}/nodes/settings` | Node Settings |
| `/server/{admin_path}/nodes/remove` | Leave Cluster |
| `/server/{admin_path}/{admin_username}/profile` | Admin Profile |
| `/server/{admin_path}/{admin_username}/preferences` | Admin Preferences |
| `/server/{admin_path}/{admin_username}/notifications` | Admin Notifications |
| `/server/{admin_path}/agents` | Agents |
| `/server/{admin_path}/logs/settings` | Log Settings |
| `/server/{admin_path}/logs/security/fail2ban` | Fail2ban Rules |
| `/server/{admin_path}/logs/{type}` | Log View |
| `/server/{admin_path}/security/reports/{tracking_id}` | Report Detail |
| `/server/{admin_path}/{admin_username}/profile/security` | Admin Profile Security |
| `/server/{admin_path}/nodes/{node}` | Node Detail |
| `/server/{admin_path}/security/auth/{kind}/new` | New Provider |
| `/server/{admin_path}/security/auth/{kind}/{provider}` | Edit Provider |
| `/server/{admin_path}/security/blocked-ips/{ip}` | Block Details |
| `/server/{admin_path}/compliance/breaches` | Breaches |
| `/server/{admin_path}/compliance/breaches/{breach_id}` | Breach Detail |
| `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Breach Investigation |
| `/server/{admin_path}/email/templates` | Email Templates |
| `/server/{admin_path}/email/templates/{name}` | Edit Email Template |
| `/server/{admin_path}/{admin_username}/profile/security/totp/setup` | TOTP Setup |
| `/server/{admin_path}/{admin_username}/profile/security/passkey/setup` | Passkey Setup |
| `/server/{admin_path}/moderation/users/{id}` | User Detail |
| `/server/{admin_path}/users/roles` | Roles |
| `/server/{admin_path}/users/roles/{id}` | Edit Role |
| `/server/{admin_path}/logs/{type}/download` | Log File (download) |
| `/server/{admin_path}/logs/{type}/export` | Log Export (download) |
| `/server/{admin_path}/logs/security/fail2ban/download` | Fail2ban File (download) |
| `/server/{admin_path}/security/blocked-ips/export` | Blocked IPs Export (download) |
| `/server/{admin_path}/compliance/breaches/{breach_id}/report` | Authority Report (download) |
| `/server/{admin_path}/compliance/report/{report_id}` | Compliance Report (download) |

The IP blocks page at `/server/{admin_path}/security/blocked-ips` links to
per-address or CIDR details at
`/server/{admin_path}/security/blocked-ips/{ip}`, where an administrator can
unblock a block, extend its duration, or make it permanent.
The SSL/TLS form includes the complete lego DNS provider list. DNS-01
credentials use separate password fields at `/server/{admin_path}/ssl/dns-credentials`;
blank fields keep saved values, clearing removes all values, and each save
requires the current admin password. Credential values are never returned to
the page or SSL settings API. Operators can set certificate
and private-key paths or upload a matching PEM pair; uploaded files are stored
under the configured SSL directory with private-key access restricted to the
server owner. Listener, certificate, private-key, and TLS version changes require
a server restart. The preference page is
`/server/{admin_path}/{admin_username}/preferences`; it stores theme,
font size, reduced motion, date format, and time format in the administrator's
own preferences. Pages require an authenticated Server Admin session; a
Regular User is redirected to their own account area. An administrator can
only read or update their own preference page.

The I2P page shows provider state, detected i2pd path or external SAM address,
the active `.b32.i2p` address, and uptime. Its settings form enables or disables
the eepsite and accepts an i2pd binary path or external SAM address. The form
can validate settings without saving them; saving restarts the provider. The page
also has a separate restart action, which requires I2P to be enabled. Address
regeneration requires the page's explicit confirmation because the old
destination stops working. The page and its forms work without JavaScript. I2P provider status is separate from the
clearnet listener; an unavailable I2P provider does not stop the server.

The URL Detection page at `/server/{admin_path}/url` edits the domain-learning
toggles, minimum sample count, and sample window. It also shows detected domains
and the inferred wildcard as read-only values. The `server.public_origin` field
sets a fixed origin for links built outside a request, such as account
activation links; when empty, the first valid `DOMAIN` host supplies the host.
The page's form and `PATCH /api/{api_version}/server/{admin_path}/url/settings`
apply changes without a restart. See [the configuration reference](configuration.md#url-detection)
for defaults and validation.

Network policy pages include GeoIP at `/server/{admin_path}/network/geoip` and
blocklist management at `/server/{admin_path}/network/blocklists`. GeoIP
controls country allow and deny lists, behavior for unknown locations and Tor
requests, and operator-defined content restrictions. Its page shows database
status and the scheduled update; administrators can also request an immediate
database refresh. The blocklist page manages the built-in read-only source and
operator-added HTTPS sources, shows rule and update status, and supports manual
updates and an IP check. Settings control enforcement, automatic updates,
reject-or-drop behavior, and blocked-request logging. The [API reference](api.md)
lists the source-management and update routes.

Security controls are split across the Security Settings page at
`/server/{admin_path}/security/settings` and Rate Limiting at
`/server/{admin_path}/security/ratelimit`. The first edits the configured
security policy, account lockout, IP-blocking, CORS, CSP, and HSTS settings; the
second edits request budgets by class. The Firewall page at
`/server/{admin_path}/security/firewall` is a read-only overview that links to
Blocked IPs, Allowlist, and Locked Accounts. Allowlist at
`/server/{admin_path}/security/allowlist` manages trusted IPs and CIDRs, which
bypass blocklist, rate-limit, and GeoIP checks. The API reference lists the
matching settings and list-management routes.

Privacy controls are at `/server/{admin_path}/privacy`. They edit the data-sale
flag, sharing conditions, consent notice and choices, cookie descriptions,
retention, and third-party disclosures. `stored_on_server` is displayed as a
read-only fact. Enabling data sale displays the CCPA warning and enables the
sold-data notice field. The public page's project-owned collection, usage, and
security text is shown in the full-page preview and is not editable there;
operators can add a sanitized Markdown extension from the privacy settings page
or Pages → Privacy. The full-page preview includes the consent banner, disables
its actions, and can show both sold and not-sold states.

Analytics settings are at `/server/{admin_path}/tracking`. The form supports
all configured providers, validates IDs and HTTPS URLs before saving, tests
self-hosted endpoints with a five-second timeout, and displays the generated
provider markup. Visitors receive tags only after analytics consent; Tor and
I2P requests never load the providers.

The own-profile page at `/server/{admin_path}/{admin_username}/profile` supports
routine password changes. The current password is required, and the new password
must satisfy `server.security.password`. A successful change revokes existing
browser sessions, rotates the CSRF secret with a one-hour grace period, records
`admin.password_changed`, and returns the browser to the shared sign-in page.

Each Server Admin can register an OpenPGP public key at
`/server/{admin_path}/{admin_username}/profile/security/pgp` for encrypted
coordinated-disclosure notifications. The matching bearer API profile GET
returns that admin's key; PATCH accepts `pgp_public_key`, validates that it is
public-key material, and only updates the token owner's own profile.

Browser report intake and response-header controls are managed separately at
`/server/{admin_path}/security/report-settings`, with a bearer-authenticated
`GET`/`PATCH` API at
`/api/{api_version}/server/{admin_path}/security/report-settings`. These
controls cover per-IP report limits, CSP report sampling, NEL behavior, and
debug-only Server-Timing.

The coordinated-disclosure keypair is managed at
`/server/{admin_path}/security/keypair`. Deletion requires the administrator's
password and typing `DELETE PGP KEY`; it revokes publication and removes both key
files. Stored PGP-encrypted reports remain in retention but cannot be
decrypted after deletion.

The Security → Locked accounts page at
`/server/{admin_path}/security/locked-accounts` lists active temporary and
permanent lockouts for Regular Users and Server Admins. Admins can clear any
listed lockout; clearing also removes its rolling failure history. The shared
defaults lock an account after 5 failures in 15 minutes for 15 minutes, after
10 failures in an hour for one hour, and permanently after 15 failures in 24
hours. Password reset clears a Regular User's lockout history, and allow-listed
client IPs bypass account lockout tracking. The matching list and unlock API
routes are documented in [the API reference](api.md).

The Email page at `/server/{admin_path}/email` edits SMTP host, port,
credentials, TLS mode, and sender identity. SMTP passwords are never shown
after saving and are persisted through the protected secrets file. The test
action sends a message to the signed-in administrator's email address.
`/server/{admin_path}/email/templates` lists embedded and customized message
templates. Each editor supports server-rendered preview, validation, sending a
sample test message to a chosen address (recorded in the audit log), saving a
custom template, and restoring its embedded default.

The scheduler page at `/server/{admin_path}/scheduler` lists registered
internal tasks, their schedules, enabled state, last run, and next run. A
Server Admin can choose an hourly, daily, weekly, monthly, or custom schedule,
enable or disable a task, inspect its recent run history, and trigger it
immediately. Schedule edits update the live scheduler and persist for the next
restart. Manual runs are started asynchronously and remain available when a
task's regular schedule is disabled.
Task timeout is configured in the merged server configuration, defaults to
`1h`, and bounds the complete run including retries. A cluster lock remains
held for twice that timeout, with a 10-minute minimum lease.

The Updates page is available at `/server/{admin_path}/updates`; the singular
`/update` route is an alias. It stores the release channel, scheduled install
choice, defer window, and minimum CLI and agent versions. Server Admins can
check for the latest channel release or explicitly confirm the verified
install flow, which validates the release checksum before replacing the
server binary and restarting the service.

The log viewer at `/server/{admin_path}/logs/{type}` shows the newest entries
from one configured log and filters by a case-sensitive substring and UTC
RFC 3339 time bounds. It supports bounded text, NDJSON, and (for a CEF-formatted
security log) CEF exports; exports record an audit event and are capped at
100,000 entries and 100 MiB. The log settings page configures allowed formats,
custom access formatting, compression, and remote syslog settings. Access
formats include Apache Combined, Apache Common, Nginx combined, JSON, and
custom; every access record carries its request ID. The page also configures
each DNS query, query-error, inbound/outbound transfer, update, notify,
security, DNSSEC, and resolver stream, including its filename and JSON or text
format. It also configures DHCP transaction and error streams and TFTP access
and error streams. Each stream has a fixed format sample and its own log
viewer and export. The format test renders one sample without writing to a
log. The Fail2ban page generates filter and jail text for operators to install
themselves; redxt does not configure Fail2ban or the firewall. Logs can be
cleared except for Audit, which is append-only and removed only by its rotation
policy. The Logs page has an Auto-refresh link that toggles a 30-second HTML
meta refresh without JavaScript. It preserves the selected log and filters and
returns to the newest page when enabled.

The internal metrics endpoints expose Prometheus text, a Grafana dashboard, and
the outbound Loki delivery status. The Loki status endpoint reports queue depth
and the last delivery result without returning log lines or sink credentials.

The Agents page at `/server/{admin_path}/agents` lists admin-scoped agents,
their connection state, last-seen time, and health summary. `/agents/add`
creates a pending agent and a 24-hour, one-use registration token; the token is
shown once. Selecting an agent opens its details page. Admins can edit an
agent's name and tags, remove it (revoking its active token and deleting its
metrics), regenerate its token, and read recent metrics through the bearer
API. Registration, heartbeat, and metrics reports use an `adm_` token with
scope `agent`. The page also supports signing-key rotation and revocation.
Regular Users manage personal agents under `/users/agents`; organization
members manage organization-scoped agents on the organization pages. These
management surfaces issue scoped enrollment credentials and configure signed
DNS zone and DHCP relay assignments. Agents have no web UI of their own.

### External identity provider settings

The Security → Auth page at `/server/{admin_path}/security/auth` enables or
disables the OIDC, LDAP, and SAML provider families. Provider lists and
create/edit pages are under `/security/auth/{kind}`; `{kind}` is `oidc`,
`ldap`, or `saml`. Configured OIDC and LDAP providers are used by the public
sign-in routes; LDAP validates user credentials over its configured TLS
transport and applies the external account mapping. The LDAP provider page
includes a credentialed live bind and group lookup that does not create a
session. SAML providers support
browser and native-client sign-in, public SP metadata, and configured single
logout. See
[Integrations](integrations.md#identity-and-account-security) for the
implemented identity flows. An enabled SAML provider with
`auto_generate_cert` creates its self-signed SP keypair when first saved. The
public certificate is kept with the provider configuration and the private
key is written to the encrypted secrets store. Providers using an operator
certificate set `auto_generate_cert` to false and configure `sp_cert_path`
and `sp_key_path`.

The SAML provider detail page can regenerate its self-signed pair or accept a
matching PEM certificate/private-key upload. Uploads are stored below the
configured SSL directory, with the private-key file restricted to the server
owner. The bearer route is
`POST /api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}/certificate`;
it accepts JSON `{ "mode": "generate" }` or multipart `mode=upload` with
`certificate` and `private_key` file parts. A mismatched pair is rejected.

The bearer API exposes provider settings at
`/api/{api_version}/server/{admin_path}/security/auth/{kind}/providers` and
the provider-specific item route below it. Responses redact stored secrets;
PATCH changes provider settings and DELETE removes a provider. These routes
require an authenticated Server Admin token.

### Branding and announcements

The Branding page at `/server/{admin_path}/branding` edits the application
title, tagline, description, logo, favicon, theme, and SEO settings, including
OpenGraph metadata and verification tags. Logo, favicon, and OpenGraph images
can be uploaded, supplied as a data URI, or referenced by HTTPS URL; each image
is limited to 256 KiB. Uploads are stored under `{data_dir}/assets/` and are
included in backups. The page submits server-rendered forms and works without
JavaScript. The matching API is documented in [the API reference](api.md).

The Announcements page at `/server/{admin_path}/announcements` lets Server
Admins enable or disable announcements, add messages, edit existing messages,
and delete messages. Each message has an ID, type (warning, info, error, or
success), title, message, UTC start and end times in ISO 8601 format, and a
dismissible setting; the end time must follow the start time. Saves validate
the complete list and become active through configuration hot reload. A
visitor's dismissal lasts while that announcement keeps the same ID.

### Tor hidden-service controls

The Tor page at `/server/{admin_path}/network/tor` shows provider status and
the onion address, and supports configuration, validation, restart, address
regeneration, vanity-address generation, and key import. The admin page remains
available when Tor is not installed or public address exposure is disabled.
Public pages expose the address only when `tor.expose` is enabled. The API
routes and methods are listed in [the API reference](api.md).

## DHCP and PXE

Organization DHCP pages manage IPv4 and IPv6 scopes, address pools,
reservations, relay assignments, client options, leases, and boot profiles.
Lease-to-DNS updates are opt-in per scope and use DHCID ownership checks so
release or expiry removes only records still owned by that client identity.
Agents can relay DHCP requests for their assigned site/interface and scope;
the server validates the relay identity against the assignment before
answering.

The global Server Admin **Boot assets** page at
`/server/{admin_path}/boot-assets` accepts bounded uploads and HTTP(S) imports,
shows asset provenance, size, digest, and state, and prevents removal while a
profile references an asset. The default upload cap is 8 GB and can be changed
in the settings page. HTTP(S) imports are also bounded by available disk space
while reserving 10% for other data. The **TFTP access** page at
`/server/{admin_path}/tftp/access` sets a private-range default, unrestricted
access, or explicit IPv4/IPv6 CIDRs. This CIDR policy applies only to TFTP;
HTTP(S) PXE delivery follows the independent access policy on each boot
profile.

Organization boot profiles select a published asset and supported client
architecture/firmware. DHCP advertises a boot path only when both the profile
and an explicitly configured server address match. TFTP is read-only; network
clients cannot upload or overwrite boot files. Large images are delivered
over the profile-scoped HTTP(S) path. The optional `pxe` host shows setup
instructions at `/`; `/pxeboot` and `/pxeboot/*` are direct in-process aliases.
Windows profiles may chain iPXE to a separately published Windows ISO.
See the [integrations guide](integrations.md#dhcp-and-network-boot) and
[API reference](api.md#dhcp-and-pxe).

## Database maintenance dashboard

If either database cannot be opened or checked during startup, the usual
database-backed admin panel is unavailable. The configured admin path still
serves a read-only maintenance dashboard with the retry count, next attempt,
and general recovery checks. It does not display credentials or raw database
errors. State-changing requests receive HTTP 503 with the canonical
`MAINTENANCE` error and `Retry-After` header; the health endpoint also returns
503 until recovery succeeds. The dashboard does not provide database repair
controls, so operators must resolve the database or storage issue at the
service or configuration level.

The bearer-authenticated SSL API is available at
`/api/{api_version}/server/{admin_path}/ssl` (`GET` and `PATCH`),
`/api/{api_version}/server/{admin_path}/ssl/renew` (`POST`), and
`/api/{api_version}/server/{admin_path}/ssl/dns-credentials` (`GET` and
`PATCH`). SSL settings can use the operator token or a usable stored Server
Admin API token in the `Authorization: Bearer` header. DNS credential reads
return variable names and set status only. Credential updates require a
global-scope Server Admin token and `current_password`; the operator token
cannot perform them. A successful `PATCH` returns lego-reported missing or
invalid credential variable names in `warnings`; values and provider error
details are never returned.

An admin can inspect the masked default API token and replace it at
`/api/{api_version}/server/{admin_path}/{admin_username}/profile/token`.
`GET` returns only the token prefix and a mask. `POST` returns a newly
generated `adm_` token once and invalidates the previous default token. These
profile routes require a stored token belonging to the named admin; the
operator token cannot read or rotate an admin's personal token.

The matching `POST .../profile/password` route accepts
`{"current_password":"…","new_password":"…"}` from a non-read-only token
owned by the named admin. It changes only that token owner's password.

The API Tokens page creates `adm_` tokens with global, read-write, or read
scope and the configured default, Never, preset, or custom expiration. A new token is shown once; the
database stores only its SHA-256 hash. The page lists only the signed-in
administrator's own tokens and revokes them without deleting their audit
history. Creation and revocation are recorded as `token.created` and
`token.revoked` events. Active tokens are marked for rotation when they reach
the configured reminder age. The bearer API also provides the server-wide token
inventory, revocation, and rotation routes documented in [the API reference](api.md).
The inventory returns metadata only; rotation preserves the token's current
scope and expiry, invalidates its prior secret, and returns the replacement
once with `Cache-Control: no-store`.

The disclosure policy is stored at `web.security.policy`. The admin page at
`/server/{admin_path}/security/policy` supports Save and Reset to default; the
reset action is a CSRF-protected `POST` to
`/server/{admin_path}/security/policy/reset`. The bearer API at
`/api/{api_version}/server/{admin_path}/security/policy` supports `GET`, `PUT`
with `{"policy":"…"}`, and `DELETE` to reset. Writes require a global-scope
admin token. Responses return Markdown source and `is_default`; `{app_name}`
and `{fqdn}` are substituted, and audit events record only the setting key and
byte count.

Guest appearance and language preferences are separate from the admin
panel and live at `/server/preferences`. This path is reserved and cannot
be configured as the admin path.

The backup page supports manual creation, listing, archive verification,
restore, deletion with incremental-base protection, and archive downloads.
Leaving the test selection blank verifies the newest full backup and every
available daily/hourly incremental with its base; choosing an archive verifies
only that archive and its required base.
Restore requires the typed confirmation `RESTORE`; encrypted archives also
require their password. A successful restore drains the current server and
exits with the service restart code after returning its response. The bearer
API at `/api/{api_version}/server/{admin_path}/backup` supports archive listing,
creation, metadata lookup, verification, deletion, and download. `POST
/api/{api_version}/server/{admin_path}/backup/restore` accepts `backup_file` and
an optional `password`; it requires a global-scope token and requests the same
graceful restart after the restore completes. Backup policy editing remains
unavailable in the panel/API.

### Cluster nodes

The authenticated `POST
/api/{api_version}/server/{admin_path}/nodes/tokens` route creates a
hostname-bound, 15-minute cluster join token and returns its plaintext once;
the database stores only its SHA-256 hash. Token creation requires a configured
shared PostgreSQL cluster and otherwise returns `cluster_not_ready`. The
cluster identity endpoint at `/api/{api_version}/server/cluster/identity` accepts
only the cluster API key and returns the process ID, cluster role, and primary
routes without caching the response. The join endpoint also accepts the global
cluster key as a bearer credential with the `token` field omitted; the response
is encrypted with that key and has no one-time token ID. Server Admins can
list and inspect registered nodes at `/server/{admin_path}/nodes`; node
settings allow the local node name and validated public URL to be edited.
Automated bootstrap application on a joining node, shared configuration and
secret synchronization, and complete cluster failover/election remain
incomplete. The authenticated `GET
/api/{api_version}/server/{admin_path}/nodes` returns the
registered node IDs, display names, validated public URLs, hostnames, versions,
commit hashes, derived heartbeat status, last heartbeat, and join time; it never
returns internal addresses. `GET` and `PATCH
/api/{api_version}/server/{admin_path}/nodes/settings` read and update the
local node ID, display name, and public URL; the ID is immutable after joining,
and a public URL must pass DNS, TLS, and local health checks. The browser UI is server-rendered
and its forms work without JavaScript; clipboard support for one-time tokens is
an optional enhancement.

Admin REST routes default to JSON. `Accept: text/plain`, a detected HTTP tool,
or a `.txt` suffix returns the shared plain-text API representation; an
explicit `Accept: application/json` takes priority over client detection. An
authorized `.txt` request for a backup download returns `404`; an unauthenticated
request keeps its authentication error. Ordinary backup downloads retain their
binary media type and bytes for every `Accept` value.
