# Configuration

## Files

redxt reads `server.yml`. Default locations:

| Environment | Config directory | Main file |
|---|---|---|
| Linux (privileged) | `/etc/webappsgo/redxt/` | `/etc/webappsgo/redxt/server.yml` |
| Linux (user) | `~/.config/webappsgo/redxt/` | `~/.config/webappsgo/redxt/server.yml` |
| macOS (privileged) | `/Library/Application Support/webappsgo/redxt/` | `server.yml` in that directory |
| macOS (user) | `~/Library/Application Support/webappsgo/redxt/` | `server.yml` in that directory |
| FreeBSD, OpenBSD, NetBSD (privileged) | `/usr/local/etc/webappsgo/redxt/` | `server.yml` in that directory |
| BSD (user) | `~/.config/webappsgo/redxt/` | `~/.config/webappsgo/redxt/server.yml` |
| Windows (Administrator) | `%ProgramData%\webappsgo\redxt\` | `server.yml` in that directory |
| Windows (user) | `%AppData%\webappsgo\redxt\` | `server.yml` in that directory |
| Docker | `/config/redxt/` | `/config/redxt/server.yml` |

The first run creates `server.yml`. Optional `server.d/*.yml` and
`server.d/*.yaml` drop-ins are loaded in byte-wise filename order; hidden
files, backups, other extensions, and subdirectories are ignored. A cluster
may also generate `server.d/cluster.yml`. `secrets.yml` is the single
credentials file. `server.yml` is secured to mode `0600` before it is read.

Comments in `server.yml` always go above the setting they document,
never inline.

## Precedence

Settings resolve from lowest to highest: built-in defaults, `server.yml`,
`server.d/` drop-ins in byte-wise filename order, generated
`server.d/cluster.yml` in Cluster Mode, `secrets.yml`, every-start environment
variables, then command-line flags. Maps merge by key; a later scalar or list
replaces the earlier value. The cluster file is applied after every ordinary
drop-in regardless of its filename.

For example, `server.mode` defaults to `production`; `server.yml` can set it
to `development`, and `MODE=debug` overrides that file value for the current
run. `--mode` has the highest priority and overrides both.

## Missing, empty and invalid values

A missing key or explicit `null` does not override a lower layer. Empty values
also fall through unless that key's definition assigns a meaning to empty.
For example, empty `web.cors` disables CORS, an empty `web.security_txt.keyservers`
list publishes nowhere, and empty `db.url` selects the local SQLite default.
The complete key reference below lists the keys and meanings where empty is a
real setting; read those rows before replacing an empty value with a fallback.

An invalid type, out-of-range value, duplicate key, or unknown key is ignored
individually with a warning naming its file, line, and key. Valid neighboring
settings remain active. A malformed configuration file is skipped (the
last-good copy remains active during a live reload); invalid settings do not
stop startup.

The following keys define an explicit meaning for an empty value, so empty
overrides a lower layer instead of falling through:

| Key | Meaning when empty |
|---|---|
| `server.port` | Selects a free port on first run and keeps the selected port |
| `server.public_origin` | Uses the first `DOMAIN` host |
| `server.base_path` | Serves from the root path |
| `server.operator_token` | Generates the operator token on first run |
| `db.driver` | Keeps the SQLite default |
| `db.url` | Uses SQLite at `{db_dir}/server.db`; a comma-separated connection list is normalized to ordered `db.cluster` members and the `db.url` key is removed |
| `db.port` | Uses the selected driver's default port |
| `db.tls.mode` | Follows the connection string when empty |
| `logging.level` | Follows the selected run mode |
| `logging.access_log.pattern` | Uses the Apache format when empty and warns once while custom format is selected |
| `logging.syslog.address` | Disables syslog forwarding |
| `logging.audit_log.group` | Gives no extra system group access |
| `metric.loki.url` | Disables Loki forwarding |
| `ssl.key` | Reads the key from the `ssl.cert` file |
| `ssl.letsencrypt.email` | Uses `contact.admin.email` |
| `web.cors` | Sends no CORS headers |
| `web.security_txt.policy` | Uses the built-in safe-harbor text |
| `branding.accent` | Uses the built-in accent color |
| `security.encryption_key` | Generates the key on first run |
| `security.encryption_key_rotated_at` | Means no rotation has occurred yet |
| `security.blocklists.message` | Uses the translated forbidden message |
| `user.preferences.use_tor_network` | Inherits the server-level `tor.outbound` setting unless the user preference overrides it |
| `notify.email.smtp.host` | Enables local SMTP autodetection |
| `notify.email.from.name` | Uses the application title |
| `notify.email.from.address` | Uses `no-reply@{fqdn}` |
| `contact.admin.email` | Has the same effect as unset |
| `contact.general.email` | Publishes no general contact address |
| `update.min_version.cli`, `update.min_version.agent` | Enforces no minimum version |
| `tor.contact_email` | Publishes no Tor contact address |
| `tor.binary`, `i2p.binary` | Detects the executable automatically |
| `branding.content.{name}.body` | Adds no custom content entry |

## Where changes are saved

The admin panel, CLI, setup flow, and API write a setting to the file that
currently supplies its effective value. If no file supplies it, the setting
is written to `server.yml`. Credentials are written to `secrets.yml`. In
Cluster Mode, shared
settings are written to the database and synchronized through
`server.d/cluster.yml`. Writes preserve other keys and comments and replace
the source file atomically. Values supplied by an every-start environment
variable or command-line flag are read-only until that override is removed.
If the supplying file is read-only, the change is refused rather than written
to another file.

## DNS migration network access

The live BIND AXFR preview accepts public unicast destinations by default.
An operator can enable internal migration sources with
`dns.migration.allow_private_targets: true` in `server.yml`, a `server.d/`
drop-in, or the Server settings page. The default is `false`. When enabled,
RFC 1918 IPv4 and IPv6 unique-local sources are allowed; loopback, link-local,
carrier-grade NAT, multicast, unspecified, and cloud metadata destinations
remain blocked. The migration client resolves a host once, validates every
answer, rejects mixed public/private results, and connects to a validated IP.

## DNS dnstap export

`dns.dnstap.enabled` controls the optional local dnstap exporter and defaults
to `false`. `dns.dnstap.socket` defaults to `dnstap.sock` and must be a
basename; redxt connects to `{log_dir}/{dns.dnstap.socket}` as a Frame Streams
client. The Server Admin settings page and authenticated API can update both
settings without restarting DNS listeners.

When enabled, each node exports completed Do53 UDP/TCP, DoT, DoQ, and DoH
query/response exchanges it handled as `CLIENT_RESPONSE` dnstap messages.
DoQ messages omit `socket_protocol`, because the dnstap protocol enum has no
DoQ value. DNS UPDATE and zone transfers are excluded. A bounded queue keeps
the consumer from delaying DNS responses; events can be dropped when the
consumer is unavailable or the queue is full. The stream includes full DNS
question names, records, and client/server addresses, so operators should
restrict access and retention at the local consumer and SIEM.

`secrets.yml` is an optional private `0600` file merged last. It stores the
operator token, encryption key, generated metrics credentials, SMTP/cache/
database passwords and tokens, credential-bearing cache/database URLs, backup
encryption password, CAPTCHA, outbound Loki bearer or Basic
credentials, metrics access tokens, contact webhook URLs and signing secrets,
LDAP bind passwords, and OIDC client secrets. LDAP and OIDC
provider credentials merge with providers by `name`. Supported credentials found in `server.yml` or a
`server.d/` drop-in are written to `secrets.yml` before their source file is
rewritten without those values. DNS-01 credentials use the flat
`ssl.letsencrypt.dns.credentials` map keyed by lego environment variable
name; plaintext values are encrypted into `secrets.yml` after the server
encryption key is available and decrypted only in memory. DNS provider
construction is checked at startup and before certificate requests when
DNS-01 is selected, and issuance uses the configured lego provider. The admin
panel can edit provider settings without returning credential values.
The DNS-01 credential status records the last successful issuance time and is
cleared when the provider or any credential changes. Credentials are
re-encrypted during server encryption-key rotation.

The saved backup encryption password is also wrapped as `enc:v1:` with
AES-256-GCM under `security.encryption_key` before it is written to
`secrets.yml`, then decrypted only in memory for scheduled runs.

On first start, redxt creates `server.operator_token` (`adm_` plus 32 random base62
characters) and the metrics service tokens `metric.prometheus.token`,
`metric.grafana.token`, and `metric.loki.status_token` (each `mtr_` plus 32
random base62 characters), stores them in `secrets.yml`,
and audits their key names without logging their values. The operator token
is printed once to the startup console. Metrics tokens remain in the private
file and authorize only their metrics service.

Drop-in files are regular `*.yml` and `*.yaml` files directly under
`server.d/`; hidden files and nested directories are ignored. Symlinks are
accepted only when their target remains inside `server.d/`. The directory is
restricted to mode `0700` and loaded files to `0600`. An unparseable file
is ignored with a warning; malformed `server.yml` uses built-in defaults
and is left in place for repair. Invalid individual values, explicit nulls,
duplicate keys are handled independently with a warning that names the
source file, line, and key, so valid neighboring settings remain active.
Unknown keys are removed without a warning; the first rewrite creates a
byte-for-byte `.bak` copy beside the file, keeps comments, and uses an atomic
replacement. Unparseable files are left untouched.

Operators may keep settings in `server.yml` or split them across any named
`server.d/*.yml` or `server.d/*.yaml` drop-ins. Drop-ins override `server.yml`
in byte-wise filename order; `secrets.yml` is applied after them. The server
does not assign settings to files, create area files, or move settings between
`server.yml` and drop-ins. In Cluster Mode it creates only the generated
`server.d/cluster.yml` file.

`page.help.mcp` stores the Markdown expansion shown in the public MCP
help page. Server Admins can edit it in Pages → Help; saving writes the key to
the file that currently supplies it, or to `server.yml` when no file overrides
the built-in default.

## URL detection

The URL Detection page at `/server/{admin_path}/url` shows the domains
detected from `DOMAIN` and trusted-proxy requests, plus the inferred wildcard.
Those values are readonly; URL detection behavior uses the fixed defaults
described in the URL & FQDN Detection rules.

`server.public_origin` is the only editable URL setting. It is shared across
cluster nodes and has no environment variable. The page and
`PATCH /api/{api_version}/server/{admin_path}/url/settings` apply changes
without a restart.

`server.public_origin` is shared across cluster nodes and has no environment
variable. When empty, links use the first valid `DOMAIN` host and the scheme
resolved from the server's configured listeners or trusted-proxy observations.
An explicit value must be an absolute origin with a scheme and host, may include
a port, and cannot include a path, query, fragment, or user information. HTTPS
is required for clearnet hosts; HTTP is accepted for loopback, private, or
overlay hosts. An IP literal is accepted only when it is loopback, private, or
assigned to one of the server's own interfaces. Invalid file values are treated
as unset with a warning.

## GeoIP and blocklists

GeoIP rules are applied from `geoip.*`. The admin page is
`/server/{admin_path}/network/geoip`; country codes use uppercase ISO 3166-1
alpha-2 values. An empty allow list allows all countries, while a non-empty
allow list takes precedence over the deny list. Requests with unknown locations
and Tor requests are separately allowed or blocked. The server fails open when
the GeoIP database is unavailable, while reporting database state in health.

| Setting | Default | Purpose |
|---|---:|---|
| `geoip.deny_countries` | `[]` | Countries to block |
| `geoip.allow_countries` | `[]` | Countries to allow; a non-empty list overrides the deny list |
| `geoip.unknown` | `allow` | Behavior for a successful lookup with no country result |
| `geoip.tor` | `allow` | Behavior for requests identified as Tor |
| `geoip.content_restrictions` | `{}` | Operator-defined country-to-content-ID restrictions |
| `geoip.presets` | `{}` | Named country lists for reuse in the page |

`security.blocklists` controls external IP and domain lists at
`/server/{admin_path}/network/blocklists`. The built-in `firehol_level1` IP
source is always present and cannot be removed or disabled individually. An
operator can add HTTPS sources in `extra_sources`; `type` is `ip` or `domain`,
`format` is `auto`, `plain`, `cidr`, or `hosts` (the last two require IP
sources), and `enabled` defaults to `true`. Source IDs are unique lowercase
identifiers of up to 64 characters and cannot be `firehol_level1`. Source URLs
cannot contain credentials or fragments and cannot resolve or redirect to
private, loopback, link-local, or otherwise prohibited destinations.

| Setting | Default | Purpose |
|---|---:|---|
| `security.blocklists.enabled` | `true` | Enable or disable enforcement for every source |
| `security.blocklists.auto_update` | `true` | Enable recurring scheduled refreshes; manual refresh remains available when disabled |
| `security.blocklists.sources` | `[]` | Operator-added source entries |
| `security.blocklists.action` | `reject` | Reject blocked requests with 403 or silently drop them |
| `security.blocklists.message` | (unset) | Optional replacement for the translated forbidden response |
| `security.blocklists.log_blocked` | `true` | Log blocked requests |

A password-verified login may wait five minutes for its second-factor
challenge. The challenge token is single-use and stored only as a SHA-256
hash in `partial_sessions`.

The sitemap does not include image entries. Atom and RSS feeds include up to
50 public items and use `seo.feed.title` for their title when it is set. The
server always serves `/sitemap.xml`, `/feed.xml`, and `/rss.xml`; when the
project has no public permalink resource, both feeds remain valid and contain
no entries.

`web.robots.allow` and `web.robots.deny` configure path prefixes emitted by
`/robots.txt`. The admin route is always disallowed. The sitemap includes only
mounted public HTML pages permitted by these rules, and the `Sitemap:` value
is resolved from each request's public origin.

`contact.dpo.name` and `contact.dpo.email` configure the public
Data Protection Officer page at `/server/dpo` and its JSON mirror at
`/api/{api_version}/server/dpo`. When no DPO email is set, the public page and
API use `contact.general.email`; the server admin email is never shown
there. If neither public address is configured, the page links to the public
security contact information.

The server never moves a setting between `server.yml` and `server.d/`, and
never merges drop-ins into new files. Settings remain under their current
names and in the file that supplies them.

`restore.max_archive_size` limits one untrusted backup archive to `20GB`;
`restore.max_expanded_size` limits its combined expanded content, including an
incremental base, to `50GB`. Invalid non-positive values fall back to these
defaults with a configuration warning. Archive and expansion limits are
checked before live files are changed, and expanded bytes are bounded while
streaming from the tar reader.

`compliance.standards` lists enabled regulatory standards. All are disabled by
default. Enabling HIPAA, SOC 2, or PCI-DSS raises the effective shared password
policy to at least 12 characters, uppercase, number, special character, 90 day
maximum age, and 12 remembered passwords. Account creation and password changes
currently enforce the length and composition requirements; password expiry and
history are not enforced yet.

`security.password` configures the shared password length and composition
requirements. Its default is 8 characters with no extra composition classes.

### Audit log permissions

`logging.audit_log.group` is an optional existing Unix group for system-mode
service installs. redxt never creates this group. A valid group makes the log
directory group-traversable (`2750`) and gives the audit log and its rotated
files group-read access (`0640`). When the group is unset or unknown, the audit
log and its rotated files are private (`0600`). User-mode installs ignore a
configured group and keep the audit log private with a `0700` log directory.
Without a valid group, a system-mode log directory remains `0755`.

`logging.audit_log.file` must be a plain filename of 1–64 ASCII letters,
digits, dots, underscores, or hyphens, beginning with a letter or digit. An
invalid value falls back to `audit.log`.

### Logging settings

Logging settings live in the root `logging` section. The access log uses
`logging.access_log.format` (`apache`, `apache_common`, `nginx`, `json`, or
`custom`); the security and audit logs use their own `format` keys. Server,
error, and debug log lines use the project-defined `text` or `json` format.
An unset `logging.level` follows the application mode:
production uses `info`, while development and debug use `debug`; an explicit
`debug`, `info`, `warn`, or `error` value overrides that default.

`logging.rotate`, `logging.retention`, and `logging.compress` are the defaults
for log rotation, retention, and gzip compression. The access and audit logs
have their own rotation settings; the audit log also has its own retention.
Every access format includes the request ID. The Server Admin log settings
page edits log formats, custom access formats, compression, and syslog
transport settings without restarting the server. DNS has separate
`logging.protocol.dns.*` streams for `queries`, `query-errors`, `xfer-in`,
`xfer-out`, `update`, `notify`, `security`, `dnssec`, and `resolver`. DHCPv4
and DHCPv6 share `logging.protocol.dhcp.transactions` and `errors`. TFTP uses
`logging.protocol.tftp.access` and `errors`. Each stream defaults to its
service-specific filename and JSON format; `text` is also available. Filenames
must be unique safe basenames inside `{log_dir}`. Protocol streams use the
shared `logging.rotate`, `logging.retention`, and `logging.compress` settings. The same Server
Admin page can change each stream's filename and format, render its sample
record without writing a log, and open it in the log viewer or export it.
Protocol events are never written to `access.log`.

| Service | Stream | Default file | Default format | Allowed formats |
|---|---|---|---|---|
| DNS | `queries` | `dns-queries.log` | JSON | JSON, text |
| DNS | `query-errors` | `dns-query-errors.log` | JSON | JSON, text |
| DNS | `xfer-in` | `dns-xfer-in.log` | JSON | JSON, text |
| DNS | `xfer-out` | `dns-xfer-out.log` | JSON | JSON, text |
| DNS | `update` | `dns-update.log` | JSON | JSON, text |
| DNS | `notify` | `dns-notify.log` | JSON | JSON, text |
| DNS | `security` | `dns-security.log` | JSON | JSON, text |
| DNS | `dnssec` | `dns-dnssec.log` | JSON | JSON, text |
| DNS | `resolver` | `dns-resolver.log` | JSON | JSON, text |
| DHCPv4 and DHCPv6 | `transactions` | `dhcp.log` | JSON | JSON, text |
| DHCPv4 and DHCPv6 | `errors` | `dhcp-errors.log` | JSON | JSON, text |
| TFTP | `access` | `tftp.log` | JSON | JSON, text |
| TFTP | `errors` | `tftp-errors.log` | JSON | JSON, text |

Each row maps to `logging.protocol.{service_id}.{log_id}.file` and
`logging.protocol.{service_id}.{log_id}.format` for the service and stream shown.
Syslog TLS files are stored by name under `{config_dir}/ssl/`.

Remote syslog delivery is disabled by default. It supports UDP, TCP with
octet-counted framing, and TLS over TCP. TLS uses certificate and hostname
verification by default; optional CA and mutual-TLS files stay under
`{config_dir}/ssl/`, and the client key must be mode `0600`. An absolute Unix
socket path is supported for UDP and TCP. `logging.syslog.debug` controls
debug forwarding to syslog independently from application debug mode.

The top-level `metrics` section controls the monitoring endpoints and outbound
Loki delivery. The Prometheus, Grafana, and Loki status tokens are separate.
`metric.loki.url` is the full `/loki/api/v1/push` URL; credentials are kept in
`secrets.yml` and never embedded in the URL. Plain HTTP is accepted only for a
loopback or private-network destination. The Loki sink batches up to 1,000 log
lines, flushes once per second, and keeps a bounded 10,000-event queue. Its
read-only status is available at `/server/metrics/loki` and does not expose log
content, target URL, tenant, credentials, or raw delivery errors.

## Maintenance Recovery

`server.maintenance` is read from the merged configuration and can be set in
`server.yml` or any drop-in.

| Setting | Default | Purpose |
|---|---:|---|
| `self_healing.retry_interval` | `30s` | Delay between background recovery attempts |
| `self_healing.max_attempts` | `0` | Retry limit; zero retries without a limit |
| `cleanup.disk_threshold` | `90` | Disk usage percentage that triggers cleanup |
| `cleanup.log_retention_days` | `7` | Age after which maintenance cleanup may remove logs |
| `notify.on_enter` | `true` | Send a notification when maintenance begins |
| `notify.on_exit` | `true` | Send a notification when maintenance ends |

Invalid retry intervals, limits, and cleanup thresholds are replaced by their
defaults and recorded as configuration warnings.

CLI and agent releases are operator-provisioned in `{data_dir}/cli/`. The
directory contains the platform binaries, `version.txt`, and `sha256.txt`;
the server publishes and streams only binaries whose checksum matches. The
`cli.binary_download.dir` setting in the merged configuration overrides this
directory, and `cli.binary_download.require_auth` defaults to `false` for CLI
downloads. Agent binary downloads always require an agent-scoped Bearer token.

When the server cannot open or validate either database during startup, it
enters read-only maintenance mode and keeps the HTTP listener and health
endpoint available. The dashboard at `/server/{admin_path}` shows the retry
state and general database recovery checks without exposing configured
credentials or internal connection errors. Health reports HTTP 503 and
`status: maintenance` until both database schemas are available; successful
recovery resumes database-backed services and removes the dashboard. A
positive `self_healing.max_attempts` stops retries at that limit; correcting
the database and restarting the server begins a new recovery cycle.

## Browser CSRF

CSRF protection is fixed on for state-changing frontend forms. The server
issues the `redxt_csrf` cookie with a signed, stateless token: a 32-byte
base64url nonce and an HMAC-SHA256 signature made with the database
`csrf_token_secret`. The current secret and any still-valid previous secret
are accepted, so an in-flight form survives a rotation. The cookie uses
`Path=/`, `SameSite=Lax`, a 30-day lifetime, no `Domain`, and is readable by
same-origin scripts; `Secure` follows the trusted request scheme. A frontend
GET issues a cookie only when the current one is missing or invalid, and only
logout rotates it.

Every frontend POST, PUT, PATCH, or DELETE checks `Sec-Fetch-Site`, then
`Origin` or `Referer` when the fetch-site header is absent, then the signed
cookie and matching `csrf_token` field or `X-CSRF-Token` header. The setup-token
entry, WebSocket upgrades, requests with `Authorization`, API routes, and
declared frontend callbacks are exempt. Every rendered POST form puts the
hidden token first; form pages use `Cache-Control: no-store`. A failure returns
403 and writes `security.csrf_failure` with the client IP, endpoint, and one of
the sanitized reasons `cross_site`, `no_cookie`, `bad_signature`, `no_field`,
or `mismatch`. Backend API and compatibility routes do not use CSRF tokens.
There are no CSRF configuration settings.

## Web Policy

`web.cors` is read from the merged configuration. Its default `"*"` allows the CORS
resolution order to use `DOMAIN` and trusted-proxy-learned origins; an explicit
comma-separated origin list takes precedence, while an empty value disables
CORS. Credentials are not allowed with the wildcard fallback.

`web.hsts` controls Strict-Transport-Security and is emitted only on TLS
responses. The default enables a two-year max age with `includeSubDomains` and
`preload`; tune it with `web.hsts.max_age_seconds`.

Browser Reporting API sinks are anonymous POST endpoints under
`/api/{api_version}/server/reports/{name}`. `web.reports.rate_limit_per_minute`
sets the shared per-IP token refill rate (default `60`), and
`web.reports.rate_limit_per_ip_burst` sets bucket capacity (default `10`).
`web.headers.nel_enabled`, `nel_max_age_seconds`,
`nel_include_subdomains`, and `nel_sample_rate` control the separate NEL
reporting group. `web.csp.reports_enabled` controls CSP report directives and
acceptance; `web.csp.reports_sample_rate` samples CSP violations. Reports are
allow-listed and sanitized before logging, and report responses contain no
request data. `web.headers.server_timing_in_debug_only` defaults to `true`;
Server-Timing is emitted only in debug mode and can be disabled with `false`.
Server Admins can change these report and response-header settings on the
dedicated `/server/{admin_path}/security/report-settings` page or its
`/api/{api_version}/server/{admin_path}/security/report-settings` API.

`web.headers.honor_dnt` defaults to `false`. When enabled, `DNT: 1` disables
non-essential cookies and personalization for that request and records the
signal in the compliance audit. It does not create a CCPA sale/sharing opt-out;
only `Sec-GPC: 1` does that.

`web.security_txt.policy` stores the operator's disclosure-policy Markdown. It is
empty by default, which selects the built-in policy. The admin page and its
GET/PUT/DELETE API edit or reset it; both public and admin API responses return
the Markdown source with `{app_name}` and `{fqdn}` substituted.

## Request limits and account protection

The configured rate budgets and request deadlines use the canonical nested
`limit.rate.*` and `limit.timeout.*` keys listed in the key reference below.
Each per-client request budget applies to a valid token when present and
otherwise to the client IP. The optional active-request cap defaults to
`max(32, min(4096, logical CPUs × 64))`.

| Setting | Default | Purpose |
|---|---:|---|
| `limit.rate.read.requests` | `120` | Page and API reads one client may make per minute |
| `limit.rate.write.requests` | `10` | Changes one client may make per minute |
| `limit.rate.health.requests` | `120` | Health checks one client may make per minute |
| `limit.rate.token_ops.requests` | `10` | Token create, reveal, rotate and revoke attempts per 15 minutes |
| `limit.rate.auth_failures.per_ip` | `5` | Failed logins from one IP before it is locked for 15 minutes |
| `limit.rate.upload.requests` | `10` | Uploads one client may make per hour |
| `limit.rate.per_client_max` | `240` | Most requests of all kinds one client may make per minute |
| `limit.max_body_size` | `10MB` | Largest body of an ordinary request; uploads have their own limit |
| `limit.max_active_requests` | unset | Requests handled at once before answering `503`; unset uses the CPU-scaled default above |
| `limit.timeout.read` | `30s` | Longest time to receive an ordinary request |
| `limit.timeout.write` | `30s` | Longest time to send an ordinary response |

Every HTTP route has one request class. `standard` applies the configured read
and write deadlines and body-size cap. `upload` has no total deadline and
aborts after a 60-second pause; `download` has no total deadline and closes
after a 60-second write stall; `stream` relies on its heartbeat or ping and
closes after missed answers; `job` returns `202` with a status URL and uses
the task's own deadline. Request headers have a fixed 10-second deadline.
Uploads, downloads, and streams share a per-client concurrency cap of eight,
keyed by authenticated principal or otherwise by client IP; allowlisted
clients bypass that cap. All classes count toward `max_active_requests`.

The HTTP server does not set a whole-request read or write timeout. The
configured `limit.timeout.read` and `limit.timeout.write` apply only to standard routes,
so large transfers and long-lived streams are not cut off by those deadlines.

`security.account_lockout` sets the rolling failure windows and lock lengths.
Defaults are 5 failures in 15 minutes for a 15-minute soft lock, 10 in one
hour for a one-hour hard lock, and 15 in 24 hours for a permanent lock.
`security.ip_block` controls automatic IP blocks: enabled and escalation both
default to `true`, the first block is `1h`, and the maximum is `7d`.
`security.ip_block.history_retention_days` defaults to `90` and accepts 1–3650;
the daily cleanup removes only released or expired history beyond that age.
`security.allowlist` defaults to `[]` and accepts addresses or CIDRs with an
optional description. Allowlisted clients bypass blocklist, rate-limit,
per-client transfer concurrency, and GeoIP checks.

## API Token Lifetimes

`security.tokens` sets the default finite lifetime, maximum finite
lifetime, and rotation reminder interval for API tokens. The default lifetime
is `0` (no expiry), the maximum is `365d`, and the reminder interval is
`90d`. The admin token form starts with the configured default and still lets
an administrator explicitly choose Never, a supported preset, or a custom
expiration. Finite expirations beyond `max_expiry` are rejected. Invalid
values fall back to the documented defaults; a reminder later than the maximum
lifetime is reduced to the maximum. The admin token list marks active tokens
for rotation once their age reaches `rotation_reminder`. Regular User token
defaults remain controlled by `security.tokens.default_expiry`, and are
also bounded by `max_expiry`.

## Environment Variables

Environment variables have closed, documented lists. There is no generic
`REDXT_*` configuration override. Variables that locate files, bind listeners,
select the run mode, name the host, or control terminal output are read on
every start and are never saved. Other configuration variables seed the
configuration on first run only; later changes have no effect. `CLUSTER_API_KEY`
and `CLUSTER_API_SERVER` are read on every start only until a node joins a
cluster. `${NAME}` references inside configured values are resolved whenever
configuration is loaded.

### Every-start variables

| Variable | Effect |
|---|---|
| `CONFIG_DIR` | Configuration directory; there is no `config.dir` setting |
| `DATA_DIR` | Data directory; overrides `data.dir` |
| `LOG_DIR` | Log directory; overrides `logging.dir` |
| `DATABASE_DIR` | SQLite database directory; has no configuration key |
| `BACKUP_DIR` | Backup directory; overrides `backup.dir` |
| `CACHE_DIR` | Cache directory; overrides `cache.dir` |
| `PORT` | Listener port, unless `--port` is supplied |
| `LISTEN` | Listener address, unless `--address` is supplied |
| `DOMAIN` | Comma-separated hostname list; the first valid entry is primary |
| `HOSTNAME` | OS hostname fallback for URL resolution; never set by the operator for this app |
| `MODE` | `production` (default), `development`, or explicit `debug` mode |
| `DEBUG` | Per-run debug opt-in; `--debug` takes precedence |
| `PID_FILE` | PID file path; `--pid` takes precedence |
| `TZ` | Process timezone used for server time formatting |
| `NO_COLOR` | Disables ANSI color output when non-empty |
| `TERM` | Terminal type; `dumb` disables color and emoji output |
| `REDXT_OUTPUT_COLOR` | Server, CLI, and agent terminal color preference |
| `REDXT_OUTPUT_EMOJI` | Server, CLI, and agent terminal emoji preference |
| `DNS_PORT` | DNS UDP/TCP listener port |
| `DOT_PORT` | DNS-over-TLS listener port |
| `DOQ_PORT` | DNS-over-QUIC listener port |
| `TFTP_PORT` | TFTP listener port |
| `DHCPV4_PORT` | DHCPv4 listener port |
| `DHCPV6_PORT` | DHCPv6 listener port |

The precedence for `PORT` is `--port`, `PORT`, `server.port`, then the
context default. For `LISTEN` it is `--address`, `LISTEN`, `server.address`,
then `[::]`. Directory flags take precedence over their environment variable,
then the matching config key and platform default. `CONFIG_DIR` locates the
configuration itself and is never stored. `DATABASE_DIR` has no key and is
reported separately by configuration inspection. `PID_FILE` and `DEBUG` are
operational values with no config key and are not listed by configuration
inspection. Raw-protocol port variables override the matching listener port
for that process and are never persisted.

### First-run variables

| Variable | First-run setting |
|---|---|
| `APPLICATION_NAME` | `branding.title` |
| `APPLICATION_TAGLINE` | `branding.tagline` |
| `DATABASE_URL` | Database connection string; credentials go to `secrets.yml` |
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Separate database settings when `DATABASE_URL` is unset; credentials go to `secrets.yml` |
| `CACHE_URL` | Cache connection string; credentials go to `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate cache settings when `CACHE_URL` is unset; credentials go to `secrets.yml` |
| `I2P_ENABLED` | Seeds `i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Seed the corresponding outgoing mail settings; the password goes to `secrets.yml` |

`DATABASE_URL` takes precedence over separate `DB_*` values, and `CACHE_URL`
takes precedence over separate `CACHE_*` values. Conflicts produce one warning
without printing values. The original connection string is retained for a
single database. A comma-separated list is split only before a recognized new
connection string and becomes numbered `db.cluster` members in order. Lists
cannot include SQLite. Credential-bearing member URLs are stored in
`secrets.yml`; supported forms and driver availability are described below.
First-run variables are ignored after seeding, so update settings in the files
or admin panel.

The database defaults to SQLite at `{db_dir}/server.db`; its `users.db` file
is stored beside it. Database connections accept a full URL or separate
`DB_*` fields. Supported URL forms are SQLite file paths and `file:` URLs,
`libsql://` and `https://` for libSQL, `postgres://` and `postgresql://` for
PostgreSQL, `mysql://` and `mariadb://` for MySQL/MariaDB, and `sqlserver://`
and `mssql://` for SQL Server. PostgreSQL libpq key-value strings and SQL
Server ADO.NET connection strings are also accepted. MongoDB uses its
project-specific `mongodb:` settings, not `db.url`.

The cache defaults to in-memory storage. When configured with a URL, it
accepts `valkey://`, `valkeys://`, `redis://`, and `rediss://`; a Unix socket
uses `unix://`. Credential-bearing URLs and passwords are stored in
`secrets.yml` and shown redacted. A database URL that cannot be parsed or
connected does not silently fall back to another database: startup enters
maintenance mode with the database connection reason.

### Conditional cluster-join variables

| Variable | Effect |
|---|---|
| `CLUSTER_API_KEY` | Automation-only global join key; not recommended |
| `CLUSTER_API_SERVER` | Primary base URL for an automated join |

These are read on every start until a joining node successfully joins. They
are then ignored. The primary node does not use `CLUSTER_API_SERVER`.

### Command-scoped variables

| Variable | Read by |
|---|---|
| `REDXT_BACKUP_PASSWORD` | `--maintenance restore` and `--maintenance backup test` |
| `REDXT_BACKUP_PASSWORD_NEW` | `--maintenance restore` |
| `REDXT_UPDATE_ATTEMPT` | Internal self-updater candidate process only; not an operator setting |

The built-in DNS listener uses UDP and TCP on port 53 by default. It follows
`server.address` unless `dns.address` names a dedicated interface. Set
`dns.enabled: false` to disable it or `dns.port` to override the standard
port. The listener port is configured with `dns.port`.
The current listeners serve verified primary and secondary zones. DNS-over-
TLS uses the shared certificate manager on port 853 by default when a usable
certificate is configured. Set `dns.dot.address` to bind it to a dedicated
interface, or leave it empty to inherit the DNS listener address. DNS-over-QUIC
uses the shared certificate manager and a dedicated QUIC listener on port 853
by default when a usable certificate is configured. Set `dns.doq.address` to
bind it to a dedicated interface, or leave it empty to inherit the DNS
listener address. DNS-over-HTTPS is available at `/dns-query` on the HTTPS listener
(GET and POST using
`application/dns-message`); requests must arrive over TLS or through a trusted
proxy that reports HTTPS. DNSCrypt is not available yet.
Authoritative and recursive QUERY responses are recorded in the local users
database with IPv4 `/24` and IPv6 `/56` client-prefix anonymization. Set
`dns.query_log_retention_days` to 1–3650 days; the default is 30 days.

Tor settings live under `tor`; the active onion address is runtime
state and is never written to `server.yml`. I2P settings live under
`i2p`. `i2p.enabled` defaults off on bare metal and in VMs, and
on in application containers; no provider or port is contacted while it is
off. When enabled, a configured or detected i2pd binary takes priority and
starts an app-managed router with a private SAM bridge. If no binary is
available, `i2p.sam_address` selects an external SAM bridge; its
default is empty, so no external router is used until configured. The app
persists the SAM destination under `{data_dir}/i2p/site/` and keeps the active
address in runtime state. `i2p.publish_address` defaults false; set it to true
to publish the active `.b32.i2p` address through `/api/autodiscover`.

`--mode` and `--debug` CLI flags take precedence over their environment
variable equivalents. Debug mode never bypasses authentication, and
credentials (keys, tokens, passwords, secrets) are redacted in every
mode, including debug.

On first run, redxt selects a random port in the 64000-64999 range if
none is configured, and persists the chosen port to `server.yml`.

## Cluster Mode

In Cluster Mode, the remote database is the source of truth for shared
settings. Each node writes those values to its generated
`server.d/cluster.yml`; the file is refreshed after changes, at startup, and
every five minutes. `server.yml` and hand-written drop-ins remain node-local.
A local value for a shared key is shadowed by the generated cluster value.
Resetting a shared key writes its default to the database; the shared row is
not deleted. If the database is unavailable, the node uses its last generated
cluster file in read-only mode.

Secrets are synchronized separately through encrypted cluster storage. The
database and cache connection credentials stay local to each node; the
encryption key is provisioned through the cluster join and key-rotation
flows.

## Reconfiguration

Configuration and database formats do not migrate between specification
versions. This project enables the application reset. When a server starts
with a recorded `server.spec_version` below the reset cutoff
(`202701011437`), it drops all application tables on the primary database
and every cluster member. SQLite files inside the application-owned database
directory are deleted after their tables are dropped; SQLite files in a
configured external directory remain in place with the application tables
removed. Before dropping tables, the reset removes the application's keys
from the configured cache; an
unreachable cache produces one warning and does not block the database reset.
It then clears the application's config, data, database, cache, log, and backup
directories, including drop-ins, backups, and mirror or sync state. Files
outside application-owned paths are left untouched.

The reset keeps the database and cache connection settings in `server.yml`
and `secrets.yml`, `{config_dir}/ssl/`, the `tor/` and `i2p/` directories
under config and data, and the audit log (`audit.log`, its `.anchor`, and
`{log_dir}/audit/`). Remote database tables that do not belong to this
application remain. The reset is destructive and there is no backup to
restore afterwards. Reconfigure the application after the reset.

## Regular User Names

`user.reserved_names` adds exact names to the built-in
Regular User username blocklist. Values are trimmed, lowercased, and
Unicode NFKC-normalized at load time. The list only adds restrictions; it
does not replace built-in entries or affect organization slugs, Server
Admin usernames, or the shared reserved-name rules.
It can be set in `server.yml` or a drop-in; the later file replaces the whole
configured list.

```yaml
user:
  reserved_names:
    - brandname
    - product-team
```

## Admin Panel

The admin panel path is configurable (default `administration`) and is
served under `/server/{admin_path}`. It must be 2–32 lowercase letters,
numbers, or interior hyphens and cannot use a reserved server route such as
`api`, `health`, `about`, `privacy`, `security`, or `preferences`. An invalid
configured value falls back to `administration`. See [Admin Panel](admin.md).

## Update Channel

`update.branch` selects `stable` (default), `beta`, or `devel`.
Channels are cumulative: beta includes stable releases, and devel includes
stable, beta, and the rolling `devel` release. The legacy values `daily`,
`rolling`, `dev`, and `development` are accepted and normalized to `devel`.
`update.auto_install` defaults to `false`; scheduled checks record
eligible releases without replacing the running binary. When enabled, a Unix
server that started elevated stages the release for the next startup. A
supervisor that restarts on failure receives exit code 75 after graceful
shutdown; OpenRC, SysV, and manual launches leave the release staged for the
next start. Non-elevated and Windows server processes do not install
automatically. `update.defer` delays scheduled eligibility by
0–365 days, while a manual update check ignores the delay. The CLI can change
the canonical setting with `redxt --update branch {stable|beta|devel}`.

## Analytics tracking

`analytics` configures one analytics provider. Supported types are
`google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`,
and `cloudflare`; an empty type or `none` disables tracking. Provider-specific
IDs and URLs are validated at startup. Matomo, Piwik, Open Web Analytics, and
Umami require an HTTPS base URL; Fathom and Plausible accept an optional
self-hosted HTTPS URL.

Tracking tags are included only when analytics cookies are enabled and the
visitor has granted analytics consent. Providers requiring generated
JavaScript load it from the same-origin `/server/tracking.js` endpoint, which
returns 404 without consent. CSP permits only the configured provider host.
Tracking is omitted for Tor and I2P requests, and the endpoint returns 404 for
overlay requests. The Simple Analytics no-script pixel is subject to the same
consent and overlay rules.

## Reference: complete key reference


**This is the one place that defines a configuration key.** Every key of `server.yml` is listed once below with its default and meaning; every other part of this spec points here and never redefines a default. A key not in these tables is unknown and is removed from its file ("Unknown Keys"). A default here and a default in a YAML example elsewhere must be equal; when they differ, this table wins.

- Every key has a name and one sentence that says what changing it changes. A value that cannot be described that way is not a key.
- A key of a PROJECT-SPECIFIC feature (a raw-service port, a limit on the project's own content) is not in these tables: the project lists it in IDEA.md `## Business logic` under a section named for the feature, with its default and meaning, and it follows the rules of this list.
- A key is `{section}.{subject}.{property}`, at most four levels. The only exceptions are `logging.protocol.{service_id}.{log_id}.*`, `notify.email.smtp.tls.mode`, `db.cluster.*`, and the names inside a map value (the provider credential names under `ssl.letsencrypt.dns.credentials`), which are map entries, not keys. One word per idea: `enabled`, `expiry` (how long something issued stays valid), `retention` (how long or how many are kept), `timeout`, `schedule`, `file`, `dir`, `url`, `host`, `port`, `user`, `password`, `token`, `default_x`, `max_x`, `min_x`, `allow_x`, `require_x`. Lists are plural. No unit in a name.
- Secrets (`*.password`, `*.token`, `*_token`, `*.api_key`, `*secret_key`, `security.encryption_key`, `ssl.letsencrypt.dns.credentials`) belong in `secrets.yml`, which uses the same key paths. The one entry of `ssl.letsencrypt.dns.credentials` that is not a secret is the key file path `DNSUPDATE_TSIG_FILE`: a path is no credential, so it stays in `server.yml` or a drop-in ("Secrets File").
- Client keys are defined in "Client Configuration Key Reference" (`cli.yml`) and "Agent Configuration Key Reference" (`agent.yml`), both in PART 33, never in these tables.
- Reload: every key is live-reloadable except the restart-required settings of "Smart Config Reload" (`server.port`, `server.address`, `server.mode`, `server.daemonize`, `server.pid_file`, the TLS listener keys `ssl.enabled`, `ssl.cert`, `ssl.key` and `ssl.min_version`, a directory key, the database connection, `logging.audit_log.group` and `logging.audit_log.file`), which apply at the next start. `ssl.letsencrypt.*` reloads live.

#### `server.*`: Server identity

| Key | Default | Description |
|-----|---------|-------------|
| `server.port` | `{random}` | Port the server listens on: one port, or `{http},{https}`; empty picks a free 64xxx port once and saves it; `0:{https}` or `none:{https}` serves HTTPS only |
| `server.address` | `"[::]"` | IP address the server listens on; quote it, a bare `[::]` is a YAML list |
| `server.mode` | `production` | `production`, `development` or `debug`; sets log detail and debugging behavior (PART 6) |
| `server.admin_path` | `administration` | URL segment of the admin panel under `/server/` |
| `server.api_version` | `v1` | Version segment of `/api/{api_version}/` routes; clients use the same |
| `server.base_path` | `/` | Path the application is served under behind a proxy; empty or `/` is the root. `/robots.txt` and `/.well-known/**` are also answered at the origin root |
| `server.public_origin` | `""` | Fixed `https://host` used in e-mailed links; empty uses the first `DOMAIN` host |
| `server.operator_token` | (generated) | Secret that grants full admin access; generated at first run when empty, kept in `secrets.yml` |
| `server.pid_file` | `true` | Write a PID file at start; ignored in containers and on Windows |
| `server.daemonize` | `false` | Detach from the terminal when started by hand |

#### `data.*`, `cache.*`, `backup.dir`, `logging.dir`: Directories and data sources

| Key | Default | Description |
|-----|---------|-------------|
| `data.dir` | `{data_dir}` | Where application data is stored (`--data`, then `DATA_DIR`, then this key) |
| `cache.dir` | `{cache_dir}` | Where disposable files are cached on disk (`--cache`, then `CACHE_DIR`, then this key) |
| `data.nvd.url` | `"https://nvd.nist.gov/feeds/json/cve/2.0"` | Where the CVE database is downloaded from (a mirror for offline sites) |
| `data.trivy.enabled` | `false` | Also download the Trivy vulnerability database |
| `data.trivy.url` | `"ghcr.io/aquasecurity/trivy-db:2"` | Where the Trivy database is pulled from (OCI layer, schema version 2) |

The configuration directory has no key: `--config`, then `CONFIG_DIR`, then the platform default locate the file itself.

#### `db.*`: Database

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `db.driver` | `sqlite` | | Database type: `sqlite`, `libsql`, `postgres`, `mysql` (`mariadb`) or `mssql`; empty keeps SQLite |
| `db.url` | `""` | | Full connection string; when set it wins over the separate fields; a recognized comma-separated list becomes numbered `db.cluster` members in order and removes `db.url`; a list containing SQLite is rejected; empty uses SQLite at `{db_dir}/server.db`; `${DATABASE_URL}` ties it to the environment |
| `db.host` | `localhost` | | Database server host |
| `db.port` | `""` | | Database server port; empty uses the driver default (PostgreSQL `5432`, MySQL and MariaDB `3306`, SQL Server `1433`) |
| `db.name` | `{project_name}` | | Database name |
| `db.user` | `{project_name}` | | Database user |
| `db.password` | `""` | | Database password (secret); `${DB_PASSWORD}` ties it to the environment |
| `db.token` | `""` | | libSQL auth token (secret) |
| `db.tls.mode` | `""` | | `disable`, `prefer`, `require`, `verify-ca` or `verify-full`; empty follows the connection string ("TLS") |
| `db.tls.ca` | `""` | | CA file to trust for the database server (not used by `libsql`) |
| `db.tls.cert` | `""` | | Client certificate file for mutual TLS (not used by `libsql`) |
| `db.tls.key` | `""` | | Key file of that client certificate (not used by `libsql`) |
| `db.pool.max_open` | `25` | | Most connections open at once |
| `db.pool.max_idle` | `5` | | Most connections kept open while idle |
| `db.pool.max_lifetime` | `5m` | minutes | A connection older than this is replaced |
| `db.pool.max_idle_time` | `1m` | minutes | A connection idle longer than this is closed |
| `db.cluster.{type}.{key}` | unset | | A database that receives a copy of the primary and can take over (PART 34 "Database Clustering") |
| `db.cluster.{num}.{type}.{key}` | unset | | The same, numbered; required for two members of one type |

#### `db.cache.*`: Cache server (Valkey/Redis)

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `db.cache.type` | `memory` | | `memory`, `valkey`, `redis` or `none`; cluster mode needs `valkey` or `redis` |
| `db.cache.url` | `""` | | Full connection string; when set it wins over the separate fields |
| `db.cache.host` | `localhost` | | Cache server host |
| `db.cache.port` | `6379` | | Cache server port |
| `db.cache.user` | `""` | | Cache ACL user |
| `db.cache.password` | `""` | | Cache password (secret) |
| `db.cache.db` | `0` | | Numbered database on the cache server |
| `db.cache.tls.mode` | `""` | | `off`, `require`, `verify-ca` or `verify-full`; empty follows the URL scheme (`rediss://`, `valkeys://` mean TLS) |
| `db.cache.tls.ca` | `""` | | CA file to trust for the cache server |
| `db.cache.tls.cert` | `""` | | Client certificate file for the cache |
| `db.cache.tls.key` | `""` | | Key file of that client certificate |
| `db.cache.pool_size` | `10` | | Most connections to the cache server |
| `db.cache.timeout` | `5s` | seconds | A cache operation is given up after this long |
| `db.cache.key_prefix` | `"{project_name}:"` | | Text put before every key, so applications can share one cache server |
| `db.cache.cluster_nodes` | `[]` | | Node list of a Valkey or Redis Cluster; listing any turns cluster mode of the client on |

#### `logging.*`: Log files and syslog

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `logging.dir` | `{log_dir}` | | Folder of the live log files (`--log`, then `LOG_DIR`, then this key) |
| `logging.level` | `""` | | `debug`, `info`, `warn` or `error`; empty follows `server.mode`; `debug` log output needs the debug flag or mode |
| `logging.rotate` | `weekly,50MB` | megabytes | When live logs roll over: `never`, `daily`, `weekly`, `monthly`, `yearly`, a size, or a time and a size joined by a comma ("Rotation Options") |
| `logging.retention` | `0` | files | Rotated files kept: a bare number is a count (`1` keeps one, `0` keeps none), a value with a unit (`30d`, `4w`, `6mo`) keeps by age, `forever` never deletes ("Retention Options") |
| `logging.compress` | `true` | | Gzip rotated files; live files are never compressed |
| `logging.access_log.file` | `access.log` | | Access log file name or path; a relative value is inside `logging.dir` |
| `logging.access_log.format` | `apache` | | `apache` (Combined), `apache_common`, `nginx`, `json` or `custom` |
| `logging.access_log.pattern` | `""` | | Line pattern used when the format is `custom`; empty falls back to `apache` with ONE warning |
| `logging.access_log.rotate` | `monthly` | megabytes | Rotation rule of the access log only |
| `logging.server_log.file` | `server.log` | | Server log file name or path |
| `logging.error_log.file` | `error.log` | | Error log file name or path |
| `logging.debug_log.file` | `debug.log` | | Debug log file name or path; written only in debug mode |
| `logging.security_log.file` | `security.log` | | Security log file name or path |
| `logging.security_log.format` | `fail2ban` | | `fail2ban`, `syslog`, `cef`, `json` or `text`; the generated Fail2ban rules need `fail2ban` |
| `logging.audit_log.file` | `audit.log` | | Audit log file name inside `logging.dir`: 1–64 characters of `[A-Za-z0-9._-]`, not ending in `.anchor` and not the name of another log |
| `logging.audit_log.format` | `ocsf` | | `ocsf` (OCSF events, one JSON object per line) or `cef` (for older tools) ("Audit Log Format") |
| `logging.audit_log.rotate` | `daily` | megabytes | Rotation rule of the audit log only |
| `logging.audit_log.retention` | `0` | files | As `logging.retention`, for rotated audit files; a compliance limit sets a minimum age ("Compliance Limits") |
| `logging.audit_log.group` | `""` | | System installs: an existing OS group that may read the audit log |
| `logging.audit_log.mask_usernames` | `false` | | Hide user names in logs; e-mail addresses are always hidden |
| `logging.audit_log.include_user_agent` | `true` | | Record the client's user agent with each audit entry that comes from a request |
| `logging.syslog.address` | `""` | | Syslog server `host`, `host:port` (`[::1]:514`) or an absolute Unix socket path; setting it turns syslog on |
| `logging.syslog.transport` | `udp` | | `udp`, `tcp` or `tls`; a missing port takes UDP and TCP 514, TLS 6514 |
| `logging.syslog.facility` | `user` | | Syslog facility |
| `logging.syslog.debug` | `false` | | Also send debug lines to syslog, only while debug mode produces them |
| `logging.syslog.tls.verify` | `true` | | Check the syslog server certificate |
| `logging.syslog.tls.ca` | `""` | | CA file to trust for the syslog server |
| `logging.syslog.tls.cert` | `""` | | Client certificate file for syslog |
| `logging.syslog.tls.key` | `""` | | Key file of that certificate |

Audit logging is required and has no switch. **Where rotated files go:** every rotated log moves to `{log_dir}/old/`, and every rotated audit log to `{log_dir}/audit/`; the live files stay in `{log_dir}`, a log with its own path included. The server creates both folders when missing.

#### `terminal.*`: Terminal output

| Key | Default | Description |
|-----|---------|-------------|
| `terminal.color` | `auto` | Color in the server's console output: `auto`, or a truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` wins |
| `terminal.emoji` | unset | Emoji in console output; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` wins |

#### `metric.*`: Metrics and network log sinks

| Key | Default | Description |
|-----|---------|-------------|
| `metric.enabled` | `true` | Serve the `/server/metrics` endpoint |
| `metric.root_alias` | `true` | Also serve it at `/metrics` |
| `metric.allow_unauthenticated` | `false` | Serve metrics without a token; firewalled networks only |
| `metric.prometheus.token` | `""` | Token Prometheus must send to scrape; generated into `secrets.yml` when unset |
| `metric.grafana.token` | `""` | Token Grafana must send to scrape; generated into `secrets.yml` when unset |
| `metric.loki.url` | `""` | Loki push URL, which MUST end in `/loki/api/v1/push` ("Loki sink"); setting it turns Loki forwarding on |
| `metric.loki.user` | `""` | User name for Loki Basic authentication |
| `metric.loki.password` | `""` | Password for Loki Basic authentication (secret) |
| `metric.loki.push_token` | `""` | Bearer token sent to Loki (secret); when set it is used instead of user and password |
| `metric.loki.status_token` | `""` | Token a caller needs to read the Loki delivery status; generated into `secrets.yml` when unset |
| `metric.loki.tenant` | `""` | Loki tenant ID (`X-Scope-OrgID`) |
| `metric.loki.environment` | `""` | Value of the `environment` label on every line |
| `metric.loki.debug` | `false` | Also send debug lines to Loki, only while debug mode produces them |

#### `ssl.*`: TLS

| Key | Default | Description |
|-----|---------|-------------|
| `ssl.enabled` | `auto` | Serve HTTPS: `auto` turns it on when a valid certificate matching `{fqdn}` is found ("Certificate Lookup Order") or Let's Encrypt is on; `true` forces it, `false` keeps plain HTTP (set `false` behind a reverse proxy that speaks HTTP to this server) |
| `ssl.cert` | `""` | Your certificate file (PEM, full chain), used instead of the automatic search; user managed, never renewed by the server |
| `ssl.key` | `""` | Key file of that certificate; empty means the key is in the `ssl.cert` file |
| `ssl.min_version` | `"TLS1.2"` | Oldest TLS version accepted: `TLS1.2` or `TLS1.3` |
| `ssl.letsencrypt.enabled` | `false` | Get and renew a certificate from Let's Encrypt |
| `ssl.letsencrypt.email` | `""` | Contact address given to Let's Encrypt; empty uses `contact.admin.email` |
| `ssl.letsencrypt.challenge` | `http-01` | How ownership is proven: `http-01`, `tls-alpn-01` or `dns-01` |
| `ssl.letsencrypt.domains` | `[]` | Extra names for the certificate, added to the `DOMAIN` hosts without duplicates |
| `ssl.letsencrypt.staging` | `false` | Use the Let's Encrypt test server; its certificates are not trusted |
| `ssl.letsencrypt.dns.provider` | `""` | DNS service used for `dns-01` |
| `ssl.letsencrypt.dns.credentials` | `{}` | That service's lego environment variables and values (secrets), for example `DNSUPDATE_TSIG_KEY: "acme"` |

#### `limit.*`: Limits

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `limit.rate.read.requests` | `120` | | Page and API reads one client may make per minute |
| `limit.rate.write.requests` | `10` | | Changes one client may make per minute |
| `limit.rate.health.requests` | `120` | | Health checks one client may make per minute |
| `limit.rate.token_ops.requests` | `10` | | Token create, reveal, rotate and revoke attempts per 15 minutes |
| `limit.rate.auth_failures.per_ip` | `5` | | Failed logins from one IP before it is locked for 15 minutes |
| `limit.rate.upload.requests` | `10` | | Uploads one client may make per hour |
| `limit.rate.per_client_max` | `240` | | Most requests of all kinds one client may make per minute |
| `limit.max_body_size` | `10MB` | megabytes | Largest body of an ordinary request; uploads have their own limit |
| `limit.max_active_requests` | unset | | Requests handled at once before answering `503`; unset is `max(32, min(4096, logical CPUs × 64))` |
| `limit.timeout.read` | `30s` | seconds | Longest time to receive an ordinary request |
| `limit.timeout.write` | `30s` | seconds | Longest time to send an ordinary response |

A request "client" is the token when the request carries a valid one, otherwise the IP address.

#### `compression.*`, `web.*`: Web

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `compression.level` | `5` | | Compression effort 1-9 (gzip, brotli); `0` turns compression off |
| `web.cors` | `"*"` | | Which other sites may call this server: `*` (every origin, no credentials), `fqdn`, `remote`, a list of origins or a mix; empty means none ("CORS") |
| `web.hsts.max_age` | `2y` | seconds | How long browsers must use HTTPS only; `0` turns HSTS off; under one year the site cannot be preloaded |
| `web.hsts.include_subdomains` | `true` | | Apply that rule to subdomains too |
| `web.hsts.preload` | `true` | | Ask browsers to ship the domain as HTTPS-only; hard to undo, and needs `include_subdomains` and at least one year |
| `web.csp.mode` | `enforce` | | Content Security Policy: `enforce`, `report-only` or `off` |
| `web.headers.honor_gpc` | `true` | | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing |
| `web.headers.honor_dnt` | `false` | | Treat `DNT: 1` like that signal, except for the sale opt-out |
| `web.robots.allow` | `["/", "/api"]` | | Paths search engines may crawl |
| `web.robots.deny` | `[]` | | Paths they may not; these also leave the sitemap |
| `web.security_txt.report_url` | `"https://github.com/{project_org}/{project_name}/security/advisories/new"` | | First place to report a vulnerability |
| `web.security_txt.policy` | `""` | | Your disclosure policy page (Markdown, at most 65,536 bytes); empty uses the built-in safe-harbor text ("Disclosure policy storage") |
| `web.security_txt.keyservers` | `["keys.openpgp.org"]` | | Where the security PGP key is published; `[]` publishes nowhere |

The `Expires` line of `security.txt` is calculated at generation, one year ahead; it has no key.

#### `branding.*`, `announcements.*`: Branding

| Key | Default | Description |
|-----|---------|-------------|
| `branding.title` | `{app_name}` | Name shown everywhere (brand, page titles, About, e-mail); default is the IDEA.md project variable `app_name`, or `project_name` without one |
| `branding.tagline` | `""` | Short slogan: one string, or a map of language tag to string |
| `branding.description` | `""` | Longer text used in page metadata (meta, OpenGraph, manifest, `llms.txt`, health); it never replaces the About content, which comes from IDEA.md |
| `branding.favicon` | `""` | Browser tab icon: an `https://` URL, a `data:` URI or a file name in `{data_dir}/assets/` |
| `branding.logo` | `""` | Logo, in the same three forms |
| `branding.theme` | `dark` | Theme for visitors without a theme cookie: `dark`, `light` or `auto` |
| `branding.accent` | `""` | Brand color `#RRGGBB`; empty uses the built-in one |
| `branding.content.{name}.format` | `md` | `md`, `html` or `txt` for your text; `header` and `footer` are `html` only; `{name}` is `header`, `about`, `privacy`, `terms` or `footer` ("Page Content") |
| `branding.content.{name}.body` | (empty) | Your text: one string, or a map from language code to string with an optional `default`; empty leaves the built-in content |
| `announcements.messages` | `[]` | Banners shown to visitors; none listed means no banner |

#### `session.*`: Sessions

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `session.admin.expiry` | `30d` | days | Admins sign in again after this long |
| `session.admin.idle_timeout` | `24h` | minutes | Admins are signed out after this much inactivity |
| `session.user.expiry` | `7d` | days | Users sign in again after this long |
| `session.user.idle_timeout` | `24h` | minutes | Users are signed out after this much inactivity |

#### `security.*`, `mfa.*`: Security

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `security.blocklists.enabled` | `true` | | Block addresses on threat lists |
| `security.blocklists.sources` | `[]` | | Lists added to the built-in `firehol_level1`, which is always active |
| `security.blocklists.message` | `""` | | Text a blocked visitor sees; empty uses the translated `errors.forbidden` |
| `security.ip_block.enabled` | `true` | | Temporarily block IPs that abuse the server |
| `security.ip_block.first_duration` | `1h` | minutes | How long the first block lasts |
| `security.ip_block.max_duration` | `7d` | minutes | Longest a repeat offender is blocked |
| `security.account_lockout.soft.attempts` | `5` | | Failed logins on one account that start a short lock |
| `security.account_lockout.soft.duration` | `15m` | minutes | Length of the short lock |
| `security.account_lockout.hard.attempts` | `10` | | Failed logins that start a long lock |
| `security.account_lockout.hard.duration` | `1h` | minutes | Length of the long lock |
| `security.account_lockout.permanent.attempts` | `15` | | Failed logins that lock the account until an admin unlocks it or the password is reset |
| `security.password.min_length` | `8` | | Shortest password |
| `security.password.require_uppercase` | `false` | | Require an uppercase letter |
| `security.password.require_lowercase` | `false` | | Require a lowercase letter |
| `security.password.require_number` | `false` | | Require a digit |
| `security.password.require_special` | `false` | | Require a symbol |
| `security.password.max_age` | `0` | days | Force a password change after this long; `0` never |
| `security.password.history` | `0` | | Number of old passwords that cannot be reused |
| `security.tokens.default_expiry` | `0` | minutes | How long a new token works (users, organizations and admins); `0` never expires. An organization token must expire, so `0` gives it `org.tokens.max_expiry` |
| `security.tokens.max_expiry` | `365d` | minutes | Longest lifetime of a token that has one; a token with no expiry is not capped |
| `security.allowlist` | `[]` | | IPs and CIDR ranges that skip blocklists, country rules and rate limits; entries are `cidr` with an optional `description`, or a bare string ("Allowlist", PART 12) |
| `security.encryption_key` | `""` | | Key that encrypts stored secrets (base64, 32 bytes); generated at first run, never edited by hand (secret) |
| `security.reports.retention` | `365d` | days | How long closed security reports are kept |
| `mfa.admin_required` | `false` | | Admins must use two-factor login |
| `mfa.user_required` | `false` | | Users must use two-factor login |
| `mfa.methods` | `[totp, passkey]` | | Second factors offered: `totp`, `passkey`, at least one |

#### `restore.*`, `proxy.*`: Restore and proxy

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `restore.max_archive_size` | `20GB` | megabytes | Largest backup file that can be restored |
| `restore.max_expanded_size` | `50GB` | megabytes | Largest size a backup may unpack to |
| `proxy.trusted` | `[]` | | Extra proxy addresses whose forwarded headers are believed (the always-trusted ranges are never listed) |
| `proxy.ip_header` | `auto` | | Header carrying the visitor's IP; `auto` tries the common ones ("Client IP Detection") |

#### `user.*`, `org.*`, `auth.*`: Accounts

| Key | Default | Description |
|-----|---------|-------------|
| `user.registration.mode` | `open` | `open` sign-up, or `private` (an admin adds users) |
| `user.registration.require_email_verification` | `true` | New e-mail addresses must be confirmed, while mail works |
| `user.registration.allowed_email_domains` | `[]` | Only these e-mail domains may sign up; empty allows all |
| `user.registration.blocked_email_domains` | `[]` | These e-mail domains may not sign up |
| `user.reserved_names` | `[]` | Extra user names nobody may take |
| `org.creation.mode` | `open` | Who may create organizations: `open`, `invite`, `admin_only` or `disabled` |
| `org.members.require_mfa` | `false` | Every organization requires two-factor login of its members; an organization may also turn it on for itself, never off |
| `org.tokens.max_expiry` | `365d` | Longest lifetime of an organization token, which always expires (valid range `1d` to `10y`; bare number: minutes); the smaller of this and `security.tokens.max_expiry` wins |
| `auth.oidc.providers` | `[]` | OpenID Connect logins; listing one turns OIDC on |
| `auth.ldap.providers` | `[]` | LDAP logins; listing one turns LDAP on |
| `auth.saml.providers` | `[]` | SAML logins; listing one turns SAML on; when a provider sets both metadata URL and XML, the URL wins |

#### `notify.*`, `contact.*`: Notifications and contacts

| Key | Default | Description |
|-----|---------|-------------|
| `notify.email.smtp.host` | `""` | Mail server; empty looks for a local one |
| `notify.email.smtp.port` | `587` | Mail server port |
| `notify.email.smtp.user` | `""` | Mail account |
| `notify.email.smtp.password` | `""` | Mail password (secret) |
| `notify.email.smtp.tls.mode` | `auto` | `auto`, `starttls`, `tls` or `none` |
| `notify.email.from.name` | `""` | Sender name; empty uses the title |
| `notify.email.from.address` | `""` | Sender address; empty is `no-reply@{fqdn}` |
| `notify.email.events` | `[backup_failed, ssl_expiring, ssl_renewal_failed, security_alert, scheduler_error, token_regenerated, update_installed, update_failed, update_staged, welcome, maintenance_entered, maintenance_recovered]` | Events e-mailed to admins; also listable: `startup`, `shutdown`, `backup_complete`, `ssl_renewed`, `update_available`. Required Security events are always sent and are not listed; `security_alert` (the other security notices) is not one of them |
| `notify.disk_low.threshold` | `85` | Warn when the disk is this percent full; `0` turns the warning off |
| `contact.admin.email` | `"webmaster@{fqdn}"` | Where server alerts go; never shown publicly; the first Server Admin's address replaces it on first install |
| `contact.security.email` | `"security@{fqdn}"` | Public address for vulnerability reports |
| `contact.abuse.email` | `"abuse@{fqdn}"` | Public address for abuse reports; `""` falls back to general, then admin |
| `contact.general.email` | `""` | Public general address; empty shows none, and mail for this role goes to the admin address |
| `contact.postmaster.email` | `"postmaster@{fqdn}"` | Where mail-system problems go, never public; `""` falls back to the admin address |
| `contact.dpo.name` | `""` | Data protection officer's name |
| `contact.dpo.email` | `""` | Data protection officer's address |
| `contact.{role}.webhooks.{transport}` | `""` | Chat or web address that also receives that role's messages; `{transport}` is `telegram`, `discord`, `slack`, `generic` or one IDEA.md declares, with its signing secret in the sibling `{transport}_secret`; `{role}` is `admin`, `security`, `abuse` or `general` |

#### `scheduler.*`: Scheduler

Only tasks an operator may turn off have `enabled`; every other task always runs on its fixed schedule ("Built-in Tasks").

| Key | Default | Description |
|-----|---------|-------------|
| `scheduler.timezone` | `America/New_York` | Time zone task times are written in |
| `scheduler.geoip_update.enabled` | `true` | Keep the country database up to date |
| `scheduler.geoip_update.schedule` | random minute on Sunday from 03:00 to 05:59 | When (cron or `@every {duration}`); saved at first run |
| `scheduler.blocklist_update.enabled` | `true` | Keep threat lists up to date |
| `scheduler.blocklist_update.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.cve_update.enabled` | `true` | Keep the vulnerability database up to date |
| `scheduler.cve_update.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.update_check.enabled` | `true` | Check for new releases |
| `scheduler.update_check.schedule` | random minute from 03:00 to 05:59 | When |
| `scheduler.public_ip_refresh.enabled` | `true` | Look up the server's public IP address for links |
| `scheduler.backup_daily.enabled` | `true` | Make a daily backup |
| `scheduler.backup_daily.schedule` | `"0 2 * * *"` | When |
| `scheduler.backup_hourly.enabled` | `false` | Also make hourly incremental backups |
| `scheduler.backup_hourly.schedule` | `"@hourly"` | When |

#### `builds.*`: Builds (only a feature that builds user-supplied source)

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `builds.egress_proxy` | `""` | | Upstream proxy URL, the build's only route out; empty gives the build no network |
| `builds.egress_proxy_token` | `""` | | Bearer token that proxy requires (secret) |

#### `backup.*`, `update.*`, `cli.*`: Backups, updates, CLI

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `backup.dir` | `{backup_dir}` | | Where backups are written (`--backup`, then `BACKUP_DIR`, then this key) |
| `backup.retention.daily` | `1` | copies | Daily full backups kept (1-365) |
| `backup.retention.weekly` | `0` | copies | Weekly backups kept (0-52) |
| `backup.retention.monthly` | `0` | copies | Monthly backups kept (0-12) |
| `backup.retention.yearly` | `0` | copies | Yearly backups kept (0-10) |
| `backup.retention.max_size` | `"10%"` | megabytes | Most space all backups may use: a percent with `%`, or a size; `0` is unlimited |
| `backup.encryption.password` | `""` | | Setting it encrypts backups (secret) |
| `update.branch` | `stable` | | Release channel: `stable`, `beta` or `devel` |
| `update.auto_install` | `false` | | Install updates instead of only announcing them; needs the update check |
| `update.defer` | `0` | duration; a bare number is days | Wait this long after a release before installing it |
| `update.min_version.cli` | `""` | | Oldest CLI accepted; empty accepts any |
| `update.min_version.agent` | `""` | | Oldest agent accepted; empty accepts any |
| `cli.binary_download.require_auth` | `false` | | A token is needed to download the CLI |

#### `tor.*`, `i2p.*`, `geoip.*`: Overlay networks and countries

| Key | Default | Description |
|-----|---------|-------------|
| `tor.enabled` | `true` | Run a `.onion` service when the `tor` binary is found |
| `tor.binary` | `""` | Path to the `tor` binary; empty finds it |
| `tor.contact_email` | `""` | The only address shown to Tor visitors |
| `tor.publish_address` | `false` | Show the `.onion` address on public pages and discovery |
| `tor.outbound` | `false` | Send this server's outgoing requests through Tor |
| `tor.allow_user_outbound` | `true` | Users may choose Tor for requests made for them |
| `i2p.enabled` | `false` | Run an I2P site; the default is `true` in an application container |
| `i2p.binary` | `""` | Path to `i2pd`; empty finds it |
| `i2p.sam_address` | `""` | External I2P router (`host:port`) used when `i2pd` is not installed |
| `i2p.publish_address` | `false` | Show the `.b32.i2p` address publicly |
| `geoip.deny_countries` | `[]` | Country codes to block |
| `geoip.allow_countries` | `[]` | Only these countries get in; overrides the deny list |
| `geoip.unknown` | `allow` | `allow` or `block` visitors with no known country |
| `geoip.tor` | `allow` | `allow` or `block` visitors on the `.onion` address |
| `geoip.content_restrictions` | `{}` | Content hidden per country code |
| `geoip.presets` | `{}` | Named country lists reused in allow and deny |

#### `privacy.*`, `compliance.*`: Privacy and compliance

| Key | Default | Description |
|-----|---------|-------------|
| `privacy.data.sold` | `false` | User data is sold; changes the notices and adds an opt-out |
| `privacy.data.stored_on_server` | `true` | The privacy page says data stays on this server |
| `privacy.data.sharing` | the three conditions of "Privacy & Consent" | Sharing conditions listed on the privacy page |
| `privacy.retention.period` | the retention text of "Privacy & Consent" | Privacy page text on how long data is kept; it deletes nothing |
| `privacy.consent.message` | the banner text of "Privacy & Consent" | Cookie banner text |
| `privacy.consent.message_sold` | the sale banner text of "Privacy & Consent" | Banner text used when data is sold |
| `privacy.consent.policy_url` | `"/server/privacy"` | Where the banner's privacy link goes |
| `privacy.consent.policy_version` | `"1"` | Recorded with each consent; raise it when the policy changes |
| `privacy.cookies.preferences_enabled` | `true` | Offer the preference cookie choice |
| `privacy.cookies.analytics_enabled` | `true` | Offer the analytics cookie choice |
| `privacy.third_party.services` | `[]` | Outside services listed on the privacy page; enabled ones are added automatically |
| `compliance.standards` | `[]` | Standards to enforce: `gdpr`, `ccpa`, `hipaa`, `soc2`, `pci_dss`, `iso27001`, `fedramp`, `lgpd`, `pipeda`, `appi`, `pdpa_th`, `pdpa_sg`; each one's effects are in "Compliance Limits" and "Compliance-Specific Behaviors"; an empty list written here is a real value (every standard off) and overrides lower layers |

An option of one standard, such as a GDPR region allow-list, is not a template key: a project that needs one declares it in IDEA.md `## Business logic`.

#### `analytics.*`, `maps.*`: Outside services

| Key | Default | Description |
|-----|---------|-------------|
| `analytics.provider` | `""` | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare`; empty or `none` is off |
| `analytics.id` | `""` | Your site ID at that service |
| `analytics.url` | `""` | Address of a self-hosted analytics server (required for matomo, piwik, owa, umami) |
| `maps.provider` | `openstreetmap` | `openstreetmap`, `custom` or `off`; maps exist only when IDEA.md declares one |
| `maps.tile_url` | `"https://tile.openstreetmap.org/{z}/{x}/{y}.png"` | Where map images come from |
| `maps.attribution` | `"© OpenStreetMap contributors"` | Credit line shown on the map |
| `maps.proxy` | `false` | The server fetches map images, so no visitor contacts the provider (required for Tor and I2P visitors) |
| `maps.geocoder_url` | `"https://nominatim.openstreetmap.org"` | Service that turns addresses into coordinates |

#### `seo.*`: Search and link previews

| Key | Default | Description |
|-----|---------|-------------|
| `seo.keywords` | `[]` | Page keywords |
| `seo.author` | `""` | Author name in page metadata |
| `seo.title_separator` | `" - "` | Text between title and tagline in `<title>` |
| `seo.meta_tags` | `{}` | Your own extra meta tags |
| `seo.canonical_url` | `""` | Preferred address search engines should index; empty uses the request origin |
| `seo.noindex` | `false` | Ask search engines not to index; the sitemap and feeds are still served |
| `seo.opengraph.enabled` | `true` | Send OpenGraph link-preview tags |
| `seo.opengraph.image` | `""` | Preview image |
| `seo.opengraph.site_name` | `""` | Preview site name; empty uses the title |
| `seo.twitter.enabled` | `true` | Send Twitter card tags |
| `seo.twitter.card` | `summary_large_image` | `summary` or `summary_large_image` |
| `seo.twitter.site` | `""` | Your site's @handle |
| `seo.twitter.creator` | `""` | The content author's @handle |
| `seo.verification.google`, `.bing`, `.yandex`, `.baidu`, `.pinterest`, `.facebook` | `""` | Ownership code that service gave you |
| `seo.verification.custom` | `[]` | Other verification tags |
| `seo.feed.title` | `""` | Feed name; empty uses the title |

#### `page.*`, `i18n.*`, `domains.*`, `healthz.*`, `cluster.*`: Pages, languages, domains, health, cluster

| Key | Default | Bare number | Description |
|-----|---------|-------------|-------------|
| `page.contact.enabled` | `true` | | Show the public report form (security, abuse, DMCA, privacy) |
| `page.contact.captcha.provider` | `simple` | | `simple`, `recaptcha` or `hcaptcha` |
| `page.contact.captcha.site_key` | `""` | | Public key from the captcha service |
| `page.contact.captcha.secret_key` | `""` | | Secret key from the captcha service (secret) |
| `page.contact.success_message` | `"Thank you for your message. We'll respond soon."` | | Message after the form is sent |
| `page.help.content` | `""` | | Help page text (Markdown) |
| `i18n.default_language` | `en` | | Language when the visitor has no preference |
| `i18n.available_languages` | `[en, es, fr, de, it, ar]` plus every embedded extra locale | | Languages offered; the six required ones cannot be removed, and every extra locale the project embeds is added |
| `domains.max_per_user` | `5` | | Custom domains per user; `0` unlimited |
| `domains.max_per_org` | `20` | | Custom domains per organization; `0` unlimited |
| `domains.allow_apex` | `true` | | Allow bare domains like `example.com` |
| `domains.allow_wildcard` | `false` | | Allow `*.example.com` |
| `domains.reserved` | `["localhost", "*.local", "*.test", "*.example", "*.invalid"]` | | Domains nobody may claim |
| `domains.blocked_patterns` | `[".*\\.(gov\|mil\|edu)$"]` | | Patterns of domains that are refused |
| `healthz.root_alias` | `false` | | Also answer health checks at `/healthz` |
| `cluster.prune_after` | `1h` | hours | Drop a node silent this long; `0` never |
| `cluster.node_id` | (generated) | | This node's unique ID (node-local) |
| `cluster.display_name` | `""` | | This node's name in the admin panel (node-local) |
| `cluster.public_url` | `""` | | This node's own address (node-local) |

#### Recorded state (written by the server, not settings)

The server writes these beside the settings. They are never edited by hand, never in the admin panel as settings, and never removed as unknown keys.

| Key | File | What it records |
|-----|------|-----------------|
| `server.spec_version` | `server.yml` and `server.db` | The `%Y%m%d%H%M` of this specification the install was set up with ("No Migrations") |
| `security.encryption_key_version` | `secrets.yml` | Version of the at-rest key, raised by each rotation |
| `security.encryption_key_rotated_at` | `secrets.yml` | UTC time of the last rotation |
