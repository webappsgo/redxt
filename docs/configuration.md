# Configuration

## Config File

redxt reads `server.yml` (never `.yaml` — a legacy `server.yaml` is
auto-migrated on startup). Default locations:

| Environment | Path |
|---|---|
| Linux (privileged) | `/etc/webappsgo/redxt/server.yml` |
| Linux (user) | `~/.config/webappsgo/redxt/server.yml` |
| Docker | `/config/redxt/server.yml` |

Comments in `server.yml` always go above the setting they document,
never inline.

`server.yml` is a private file and is secured to mode `0600` before it is
read. Config saves use a temporary file in the same directory, sync the
file, atomically replace `server.yml`, and sync the directory where the
operating system supports directory syncing.

Settings resolve in priority order: CLI flag > environment variable >
`secrets.yml` > `server.d/cluster.yml` in Cluster Mode > other `server.d/`
drop-ins in byte-wise filename order > `server.yml` > built-in default. Maps
merge by key; a later scalar or list replaces the earlier value.

## DNS migration network access

The live BIND AXFR preview accepts public unicast destinations by default.
An operator can enable internal migration sources with
`dns.migration.allow_private_targets: true` in `server.yml`, a `server.d/`
drop-in, or the Server settings page. The default is `false`. When enabled,
RFC 1918 IPv4 and IPv6 unique-local sources are allowed; loopback, link-local,
carrier-grade NAT, multicast, unspecified, and cloud metadata destinations
remain blocked. The migration client resolves a host once, validates every
answer, rejects mixed public/private results, and connects to a validated IP.

`secrets.yml` is an optional private `0600` file merged last. It stores the
operator token, encryption key, generated metrics credentials, SMTP/cache/
database passwords and tokens, credential-bearing cache/database URLs, backup
encryption password, CAPTCHA and CVE API secrets, outbound Loki bearer or Basic
credentials, metrics access tokens, contact webhook URLs and signing secrets,
LDAP bind passwords, and OIDC client secrets. LDAP and OIDC
provider credentials merge with providers by `name`. Supported credentials found in `server.yml` or a
`server.d/` drop-in are written to `secrets.yml` before their source file is
rewritten without those values. DNS-01 credentials use the flat
`server.ssl.letsencrypt.dns_credentials` map keyed by lego environment variable
name; plaintext values are encrypted into `secrets.yml` after the server
encryption key is available and decrypted only in memory. DNS provider
construction is checked at startup and before certificate requests when
DNS-01 is selected, and issuance uses the configured lego provider. The admin
panel can edit provider settings without returning credential values.
Issuance status tracking and key-rotation support remain in progress.

The saved backup encryption password is also wrapped as `enc:v1:` with
AES-256-GCM under `server.security.encryption_key` before it is written to
`secrets.yml`. Plaintext values from older configuration are migrated after
the server key is available, then decrypted only in memory for scheduled runs.

On first start, redxt creates `server.token` (`adm_` plus 32 random base62
characters) and the metrics service tokens `metrics.prometheus.token`,
`metrics.grafana.token`, and `metrics.loki.token.pull` (each `mtr_` plus 32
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
duplicate keys, and unknown keys are handled independently with a warning
that names the source file, line, and key, so valid neighboring settings
remain active.

Operators may keep settings in `server.yml` or split them across any named
`server.d/*.yml` or `server.d/*.yaml` drop-ins. Drop-ins override `server.yml`
in byte-wise filename order; `secrets.yml` is applied after them. The server
does not assign settings to files, create area files, or move settings between
`server.yml` and drop-ins. In Cluster Mode it creates only the generated
`server.d/cluster.yml` file.

`server.pages.help.mcp` stores the Markdown expansion shown in the public MCP
help page. Server Admins can edit it in Pages → Help; saving writes the key to
the file that currently supplies it, or to `server.yml` when no file overrides
the built-in default.

## URL detection

`server.url_detection` controls learning from trusted-proxy requests. The
settings can be changed on the Server Admin page at
`/server/{admin_path}/url`; changes refresh the resolver without a restart.

| Setting | Default | Purpose |
|---|---:|---|
| `server.url_detection.learning` | `true` | Learn host patterns from trusted-proxy requests |
| `server.url_detection.min_samples` | `3` | Samples required before a learned host contributes to the inferred wildcard; valid range 1–1000 |
| `server.url_detection.sample_window` | `5m` | Sample window; valid range 1 minute–24 hours |
| `server.url_detection.log_changes` | `true` | Log detected-domain changes |
| `server.url_detection.live_reload` | `true` | Apply learned-domain changes live |
| `server.public_origin` | empty | Fixed origin for links built without a request, such as account activation links |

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
| `geoip.unknown_behavior` | `allow` | Behavior for a successful lookup with no country result |
| `geoip.tor_behavior` | `allow` | Behavior for requests identified as Tor |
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
| `security.blocklists.extra_sources` | `[]` | Operator-added source entries |
| `security.blocklists.action` | `reject` | Reject blocked requests with 403 or silently drop them |
| `security.blocklists.reject_message` | (unset) | Optional replacement for the translated forbidden response |
| `security.blocklists.log_blocked` | `true` | Log blocked requests |

`server.auth.partial_session_ttl` controls how long a password-verified login
may wait for its second-factor challenge. It defaults to `5m`; a non-positive
value is reset to that default with a configuration warning. The token is
single-use and stored only as a SHA-256 hash in `partial_sessions`.

`server.seo.sitemap.max_urls` sets the sitemap URL limit (1–50,000; default
50,000), and `server.seo.sitemap.include_images` controls image URLs when
public image entries exist. `server.seo.feed.max_items` sets the feed entry
limit (1–200; default 50), while `server.seo.feed.title` overrides the
application name used by the Atom and RSS channels. The server always serves
`/sitemap.xml`, `/feed.xml`, and `/rss.xml`; when the project has no public
permalink resource, both feeds remain valid and contain no entries.

`web.robots.allow` and `web.robots.deny` configure path prefixes emitted by
`/robots.txt`. The admin route is always disallowed. The sitemap includes only
mounted public HTML pages permitted by these rules, and the `Sitemap:` value
is resolved from each request's public origin.

`server.contact.dpo.name` and `server.contact.dpo.email` configure the public
Data Protection Officer page at `/server/dpo` and its JSON mirror at
`/api/{api_version}/server/dpo`. When no DPO email is set, the public page and
API use `server.contact.general.email`; the server admin email is never shown
there. If neither public address is configured, the page links to the public
security contact information.

The server never moves a setting between `server.yml` and `server.d/`, and
never merges drop-ins into new files. Renamed legacy keys are updated in place
in the file where they were found. When only legacy `yaml.d/` exists, a
writable configuration directory renames it to `server.d/`; read-only
configuration keeps and reads `yaml.d/` as the drop-in directory.

`server.restore` limits untrusted backup extraction:

| Setting | Default | Purpose |
|---|---:|---|
| `max_archive_size` | `20GB` | Maximum size of one archive |
| `max_expanded_size` | `50GB` | Maximum combined expanded bytes, including an incremental base |
| `max_files` | `1000000` | Maximum entries, including the manifest and incremental base |
| `max_path_length` | `4096` | Maximum entry path length in bytes |

Invalid non-positive values fall back to these defaults with a configuration
warning. Archive, combined expansion, entry-count, and path-length limits are
checked before live files are changed; expanded bytes are bounded while
streaming from the tar reader.

`server.compliance` lists enabled regulatory standards. All are disabled by
default. Enabling HIPAA, SOC 2, or PCI-DSS raises the effective shared password
policy to at least 12 characters, uppercase, number, special character, 90 day
maximum age, and 12 remembered passwords. Account creation and password changes
currently enforce the length and composition requirements; password expiry and
history are not enforced yet.

`server.security.password` configures the shared password length and composition
requirements. Its default is 8 characters with no extra composition classes.

### Audit log permissions

`log.audit.group` is an optional existing Unix group for system-mode
service installs. redxt never creates this group. A valid group makes the log
directory group-traversable (`2750`) and gives the audit log and its rotated
files group-read access (`0640`). When the group is unset or unknown, the audit
log and its rotated files are private (`0600`). User-mode installs ignore a
configured group and keep the audit log private with a `0700` log directory.
Without a valid group, a system-mode log directory remains `0755`.

`log.audit.file` must be a plain filename of 1–64 ASCII letters,
digits, dots, underscores, or hyphens, beginning with a letter or digit. An
invalid value falls back to `audit.log`.

### Logging settings

Logging settings live at the root `log` key. The access log uses
`log.access.type` (`apache`, `apache_common`, `nginx`, `json`, or `custom`), and the server,
error, audit, security, and debug logs use their own `type` keys. The audit
format is always JSON. An unset `log.level` follows the application mode:
production uses `info`, while development and debug use `debug`; an explicit
`debug`, `info`, `warn`, or `error` value overrides that default.

`log.rotate`, `log.keep`, and `log.compress` are the defaults for log
rotation, retention, and gzip compression. `log.access.rotate` and the audit
rotation, retention, and compression settings can override those defaults.
Every access format includes the request ID. The Server Admin log settings
page edits log formats, custom access formats, compression, and syslog
transport settings without restarting the server. DNS has separate
`log.protocol.dns.*` streams for `queries`, `query-errors`, `xfer-in`,
`xfer-out`, `update`, `notify`, `security`, `dnssec`, and `resolver`. DHCPv4
and DHCPv6 share `log.protocol.dhcp.transactions` and `errors`. TFTP uses
`log.protocol.tftp.access` and `errors`. Each stream defaults to its
service-specific filename and JSON format; `text` is also available. Filenames
must be unique safe basenames inside `{log_dir}`. Protocol streams use the
shared `log.rotate`, `log.keep`, and `log.compress` settings. The same Server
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

Each row maps to `log.protocol.{service_id}.{log_id}.file` and
`log.protocol.{service_id}.{log_id}.type` for the service and stream shown.
Syslog TLS files are stored by name under `{config_dir}/ssl/`.

Remote syslog delivery is disabled by default. It supports UDP, TCP with
octet-counted framing, and TLS over TCP. TLS uses certificate and hostname
verification by default; optional CA and mutual-TLS files stay under
`{config_dir}/ssl/`, and the client key must be mode `0600`. An absolute Unix
socket path is supported for UDP and TCP. `log.syslog.forward_debug` controls
debug forwarding to syslog independently from application debug mode.

The top-level `metrics` section controls the monitoring endpoints and outbound
Loki delivery. The Prometheus, Grafana, and Loki status tokens are separate.
`metrics.loki.url` is the full `/loki/api/v1/push` URL; credentials are kept in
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

The double-submit CSRF cookie is controlled by `server.csrf` in the merged
configuration. `enabled` defaults to `true`; `secure` accepts `auto`,
`true`, or `false` and defaults to `auto`, which sets the cookie's `Secure`
attribute when the request scheme resolves to HTTPS. `exempt_paths` lists
frontend paths that cannot use browser form tokens; backend API and other
protocol routes are outside CSRF validation.

## Web Policy

`web.cors` is read from the merged configuration. Its default `"*"` allows the CORS
resolution order to use `DOMAIN` and trusted-proxy-learned origins; an explicit
comma-separated origin list takes precedence, while an empty value disables
CORS. Credentials are not allowed with the wildcard fallback.

`web.hsts` controls Strict-Transport-Security and is emitted only on TLS
responses. The default enables a two-year max age with `includeSubDomains` and
`preload`; tune it with `web.hsts.max_age_seconds`. Legacy `server.web.*`
settings migrate into root `web.*` settings.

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

`web.security.policy` stores the operator's disclosure-policy Markdown. It is
empty by default, which selects the built-in policy. The admin page and its
GET/PUT/DELETE API edit or reset it; both public and admin API responses return
the Markdown source with `{app_name}` and `{fqdn}` substituted.

## Request limits and account protection

The Rate Limiting page at `/server/{admin_path}/security/ratelimit` edits the
`limit.*` request budgets. Each class window is an integer number of seconds
from 1 to 86,400. The global burst is an additional ceiling across endpoint
classes. `max_active_requests` may be set from 1 to 65,536; when omitted, its
value is `max(32, min(4096, logical CPUs × 64))`.

| Setting | Default | Purpose |
|---|---:|---|
| `limit.read.requests` / `limit.read.window` | `120` / `60` | GET and HEAD requests per IP or authenticated token |
| `limit.write.requests` / `limit.write.window` | `10` / `60` | POST, PUT, PATCH, and DELETE requests per IP or token |
| `limit.health.requests` / `limit.health.window` | `120` / `60` | Health and status requests per IP or token |
| `limit.strict.requests` / `limit.strict.window` | `10` / `900` | Token issue, reveal, rotate, and revoke requests |
| `limit.auth_failures.requests` / `limit.auth_failures.window` | `5` / `900` | Failed authentications per IP |
| `limit.auth_failures.prefix_requests` | `20` | Failed comparisons against one token prefix across all IPs |
| `limit.auth_failures.global_requests` | `1000` | Failed attempts server-wide |
| `limit.file_upload.requests` / `limit.file_upload.window` | `10` / `3600` | Uploads per hour per authenticated principal and client IP |
| `limit.global_burst` | `240` | Maximum requests per minute across endpoint classes |
| `limit.max_body_size` | `10MB` | Largest accepted request body |
| `limit.max_active_requests` | CPU-scaled | Optional active-request cap override |
| `limit.read_timeout` / `limit.write_timeout` / `limit.idle_timeout` | `30s` / `30s` / `120s` | HTTP read, write, and keep-alive idle timeouts |

`security.account_lockout` sets the rolling failure windows and lock lengths.
Defaults are 5 failures in 15 minutes for a 15-minute soft lock, 10 in one
hour for a one-hour hard lock, and 15 in 24 hours for a permanent lock.
`security.ip_block` controls automatic IP blocks: enabled and escalation both
default to `true`, the first block is `1h`, and the maximum is `7d`.
`security.ip_block.history_retention_days` defaults to `90` and accepts 1–3650;
the daily cleanup removes only released or expired history beyond that age.
`security.allowlist` defaults to `[]` and accepts addresses or CIDRs with an
optional description. Allowlisted clients bypass blocklist, rate-limit, and
GeoIP checks.

## API Token Lifetimes

`server.security.tokens` sets the default finite lifetime, maximum finite
lifetime, and rotation reminder interval for API tokens. The default lifetime
is `0` (no expiry), the maximum is `365d`, and the reminder interval is
`90d`. The admin token form starts with the configured default and still lets
an administrator explicitly choose Never, a supported preset, or a custom
expiration. Finite expirations beyond `max_expiry` are rejected. Invalid
values fall back to the documented defaults; a reminder later than the maximum
lifetime is reduced to the maximum. The admin token list marks active tokens
for rotation once their age reaches `rotation_reminder`. Regular User token
defaults remain controlled by `server.users.tokens.expiration_days`, and are
also bounded by `max_expiry`.

## Environment Variables

Init-only variables apply only on first run and are then persisted into
`server.yml`:

`CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`,
`PORT`, `LISTEN`, `APPLICATION_NAME`, `APPLICATION_TAGLINE`, `DATABASE_URL`,
`DATABASE_DRIVER`, `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`,
`DB_PASSWORD`, `CACHE_URL`, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`,
`CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD`

Database and cache connection variables seed `server.yml` on first run only.
`DATABASE_URL` takes precedence over the separate `DB_*` variables;
`CACHE_URL` takes precedence over the separate `CACHE_*` variables. When a
URL and separate variables are both set, one warning names the ignored
variables without printing their values. Database passwords and credentialed
URLs are saved to `secrets.yml`. `DB_TYPE` takes precedence over the deprecated
`DATABASE_DRIVER` alias. A `DB_HOST` file URL or absolute path selects SQLite;
a network host or Unix socket requires `DB_TYPE`.

SQLite, libSQL, and PostgreSQL connections are supported. PostgreSQL uses one
configured database for both logical stores while preserving separate server
and user table sets. MySQL/MariaDB, SQL Server, and MongoDB settings are
recognized for first-run configuration, but their drivers are not available in
the current build; startup reports that the selected driver is unavailable.

`DATABASE_URL` also accepts PostgreSQL libpq key-value strings and SQL Server
ADO.NET connection strings. Their fields seed the same in-memory driver
settings, but the original string is retained. A native `password` value is
stored with the connection string in `secrets.yml`; configuration output masks
that value. Other key-value formats, including `jdbc:` URLs, are rejected and
never select SQLite as a fallback.

For SQLite, a configured absolute path or `file:` URL selects the
`server.db` file directly. The separate `users.db` file is opened beside it.
Invalid SQLite URLs fail startup database initialization instead of silently
using the default database path.

| Variable | First-run setting |
|---|---|
| `DATABASE_URL` | Full database connection string; driver inferred from its scheme |
| `DB_TYPE` | Database driver (`sqlite`, `libsql`, `postgres`, `mysql`, `mssql`, or `mongodb`) |
| `DB_HOST` | Database host, Unix socket, or SQLite file path |
| `DB_PORT` | Database port; driver default when unset |
| `DB_NAME` | Database name |
| `DB_USER` | Database username |
| `DB_PASSWORD` | Database password, stored in `secrets.yml` |
| `DATABASE_DRIVER` | Deprecated alias for `DB_TYPE` |
| `CACHE_URL` | Full cache connection string; type inferred from its scheme |
| `CACHE_TYPE` | `valkey` or `redis` (case-insensitive) |
| `CACHE_HOST` | Cache host or Unix socket URL |
| `CACHE_PORT` | Cache port; `6379` when unset |
| `CACHE_DB` | Numeric cache database index; `0` when unset |
| `CACHE_USER` | Cache ACL username |
| `CACHE_PASSWORD` | Cache password, stored in `secrets.yml` |

Two further path variables are read on every start and override the
resolved path directly rather than being persisted:

| Variable | Effect |
|---|---|
| `CACHE_DIR` | Overrides the resolved cache directory |
| `PID_FILE` | Overrides the resolved PID file path |

Runtime variables are applied on every start and are never written back
to `server.yml`:

| Variable | Effect |
|---|---|
| `DNS_PORT` | DNS UDP/TCP listener port; overrides `dns.port` at runtime |
| `DOT_PORT` | DNS-over-TLS listener port; overrides `dns.dot.port` at runtime |
| `DOQ_PORT` | DNS-over-QUIC listener port; overrides `dns.doq.port` at runtime |
| `HOSTNAME` | Fallback hostname used by URL variable resolution when the OS hostname is unavailable |

SMTP delivery can be configured entirely from the environment, which
overrides `server.notifications.email.smtp.*` in `server.yml`:

| Variable | Effect |
|---|---|
| `SMTP_HOST` | SMTP server hostname |
| `SMTP_PORT` | SMTP server port; a non-numeric value is ignored with a warning |
| `SMTP_USERNAME` | SMTP authentication username |
| `SMTP_PASSWORD` | SMTP authentication password; redacted in all logs and in debug mode |
| `SMTP_TLS` | Enable TLS; a non-boolean value is ignored with a warning |
| `SMTP_FROM_NAME` | Display name on outgoing mail |
| `SMTP_FROM_EMAIL` | Envelope and header From address |
| `I2P_ENABLED` | Overrides `server.i2p.enabled` on every start |

The built-in DNS listener uses UDP and TCP on port 53 by default. It follows
`server.listen` unless `dns.address` names a dedicated interface. Set
`dns.enabled: false` to disable it or `dns.port` to override the standard
port. `DNS_PORT` overrides `dns.port` at runtime and is never persisted.
The current listeners serve verified primary and secondary zones. DNS-over-
TLS uses the shared certificate manager on port 853 by default when a usable
certificate is configured. Set `dns.dot.address` to bind it to a dedicated
interface, or leave it empty to inherit the DNS listener address. `DOT_PORT`
overrides `dns.dot.port` at runtime and is never persisted. DNS-over-QUIC
uses the shared certificate manager and a dedicated QUIC listener on port 853
by default when a usable certificate is configured. Set `dns.doq.address` to
bind it to a dedicated interface, or leave it empty to inherit the DNS
listener address. `DOQ_PORT` overrides `dns.doq.port` at runtime and is never
persisted. DNS-over-HTTPS is available at `/dns-query` on the HTTPS listener
(GET and POST using
`application/dns-message`); requests must arrive over TLS or through a trusted
proxy that reports HTTPS. DNSCrypt is not available yet.
Authoritative and recursive QUERY responses are recorded in the local users
database with IPv4 `/24` and IPv6 `/56` client-prefix anonymization. Set
`dns.query_log_retention_days` to 1–3650 days; the default is 30 days.

Tor settings live under `server.tor`; the active onion address is runtime
state and is never written to `server.yml`. I2P settings live under
`server.i2p`. `server.i2p.enabled` defaults off on bare metal and in VMs, and
on in application containers; no provider or port is contacted while it is
off. When enabled, a configured or detected i2pd binary takes priority and
starts an app-managed router with a private SAM bridge. If no binary is
available, `server.i2p.sam_address` selects an external SAM bridge; its
default is empty, so no external router is used until configured. The app
persists the SAM destination under `{data_dir}/i2p/site/` and keeps the active
address in runtime state. `server.i2p.expose` defaults false; set it to true
to publish the active `.b32.i2p` address through `/api/autodiscover`.

Mode and debug behavior:

| Variable | Effect |
|---|---|
| `MODE` | `production` (default), `development`, or `debug` |
| `DEBUG` | Enables `/debug/*`, pprof, expvar — independent of `MODE` |

`--mode` and `--debug` CLI flags take precedence over their environment
variable equivalents. Debug mode never bypasses authentication, and
credentials (keys, tokens, passwords, secrets) are redacted in every
mode, including debug.

On first run, redxt selects a random port in the 64000-64999 range if
none is configured, and persists the chosen port to `server.yml`.

## Regular User Names

`server.users.username_blocklist_extra` adds exact names to the built-in
Regular User username blocklist. Values are trimmed, lowercased, and
Unicode NFKC-normalized at load time. The list only adds restrictions; it
does not replace built-in entries or affect organization slugs, Server
Admin usernames, or the shared reserved-name rules.
It can be set in `server.yml` or a drop-in; the later file replaces the whole
configured list.

```yaml
server:
  users:
    username_blocklist_extra:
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

`server.update.branch` selects `stable` (default), `beta`, or `devel`.
Channels are cumulative: beta includes stable releases, and devel includes
stable, beta, and the rolling `devel` release. The legacy values `daily`,
`rolling`, `dev`, and `development` are accepted and normalized to `devel`.
`server.update.auto_install` defaults to `false`; scheduled checks record
eligible releases without replacing the running binary. When enabled, a Unix
server that started elevated stages the release for the next startup. A
supervisor that restarts on failure receives exit code 75 after graceful
shutdown; OpenRC, SysV, and manual launches leave the release staged for the
next start. Non-elevated and Windows server processes do not install
automatically. `server.update.defer_days` delays scheduled eligibility by
0–365 days, while a manual update check ignores the delay. The CLI can change
the canonical setting with `redxt --update branch {stable|beta|devel}`.

## Analytics tracking

`server.tracking` configures one analytics provider. Supported types are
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
