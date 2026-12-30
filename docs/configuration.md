# Configuration

## Files

redxt reads `server.yml` (never `.yaml` — a legacy `server.yaml` is
auto-migrated on startup). Default locations:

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
For example, empty `web.cors` disables CORS, an empty `web.security.keyservers`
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
| `server.baseurl` | Serves from the root path |
| `server.token` | Generates the operator token on first run |
| `db.driver` | Keeps the SQLite default |
| `db.url` | Uses SQLite at `{db_dir}/server.db` |
| `db.port` | Uses the selected driver's default port |
| `db.sslmode` | Uses TLS only when the connection string requests it |
| `log.level` | Follows the selected run mode |
| `log.custom`, `log.access.custom` | Falls through between the two custom format keys; with both empty, uses Apache format and warns once |
| `log.audit.compress` | Follows `log.compress` |
| `log.syslog.address` | Disables syslog forwarding |
| `log.audit.group` | Gives no extra system group access |
| `metrics.loki.url` | Disables Loki forwarding |
| `ssl.key` | Reads the key from the `ssl.cert` file |
| `ssl.letsencrypt.email` | Uses `contact.admin.email` |
| `web.cors` | Sends no CORS headers |
| `web.security.policy` | Uses the built-in safe-harbor text |
| `web.ui.accent` | Uses the built-in accent color |
| `security.encryption_key` | Generates the key on first run |
| `security.encryption_key_rotated_at` | Means no rotation has occurred yet |
| `security.blocklists.reject_message` | Uses the translated forbidden message |
| `user.preferences.use_tor_network` | Inherits `tor.use_network` |
| `notify.email.smtp_host` | Enables local SMTP autodetection |
| `notify.email.from_name` | Uses the application title |
| `notify.email.from_email` | Uses `no-reply@{fqdn}` |
| `contact.admin.email` | Has the same effect as unset |
| `contact.general.email` | Publishes no general contact address |
| `update.cli_min_version`, `update.agent_min_version` | Enforces no minimum version |
| `tor.contact_email` | Publishes no Tor contact address |
| `tor.binary`, `i2p.binary` | Detects the executable automatically |
| `branding.content.{name}.body` | Adds no custom content entry |

## Where changes are saved

The admin panel, CLI, setup flow, and API write a setting to the file that
currently supplies its effective value. If no file supplies it, the setting
is written to `server.yml`. Credentials are written to `secrets.yml`; a
credential found elsewhere is migrated there. In Cluster Mode, shared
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
The DNS-01 credential status records the last successful issuance time and is
cleared when the provider or any credential changes. Credentials are
re-encrypted during server encryption-key rotation.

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
| `CONFIG_DIR` | Configuration directory; takes precedence over `server.yml`'s informational `config.dir` |
| `DATA_DIR` | Data directory; overrides `data.dir` |
| `LOG_DIR` | Log directory; overrides `log.dir` |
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
| `DATABASE_DRIVER` | Deprecated alias for `DB_TYPE` |
| `CACHE_URL` | Cache connection string; credentials go to `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate cache settings when `CACHE_URL` is unset; credentials go to `secrets.yml` |
| `I2P_ENABLED` | Seeds `i2p.enabled` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Seed the corresponding outgoing mail settings; the password goes to `secrets.yml` |

`DATABASE_URL` takes precedence over separate `DB_*` values, and `CACHE_URL`
takes precedence over separate `CACHE_*` values. Conflicts produce one warning
without printing values. `DB_TYPE` takes precedence over the deprecated
`DATABASE_DRIVER` alias. The original connection string is retained; supported
forms and driver availability are described in the database reference below.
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
`server.listen` unless `dns.address` names a dedicated interface. Set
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

## Upgrading

When only the legacy `yaml.d/` directory exists, a writable configuration
directory renames it to `server.d/` without changing its contents. If both
directories exist, `server.d/` is used and `yaml.d/` is ignored with a
warning. A read-only configuration directory keeps and reads `yaml.d/` as the
drop-in directory. Legacy configuration keys are renamed in place in the
file where they were found. Before a writable file is changed, the server
keeps a byte-for-byte `.bak` copy beside it; backup files are not loaded as
configuration.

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

## Reference: complete key reference

This reference covers every key listed in AI.md PART 5. Types follow the
documented default and value contract. A restart is required only for keys
marked `Yes`; all other settings reload without restarting the server.
Project-specific DNS, DHCP, TFTP, PXE, and other service settings are
documented with their feature guides; that separate reference remains in
progress.

#### `server.*`: Server identity

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.port` | port | `{random}` | Yes | Listen port; empty picks a free port in the 64xxx range at first run, then keeps it; `0:{https}` or `none:{https}` serves HTTPS only |
| `server.address` | string | `"[::]"` | Yes | Listen address; quote it, a bare `[::]` is a YAML list (default dual-stack) |
| `server.mode` | string | `production` | Yes | `production`, `development` or `debug` (explicit opt-in) |
| `server.fqdn` | string | `{hostname}` | No | Host name detected at first run, informational: `DOMAIN` fixes the public host |
| `server.public_origin` | string | `""` | No | Fixed origin for links that must not follow the request host; empty uses the first `DOMAIN` host |
| `server.admin_path` | string | `administration` | No | URL path of the admin panel |
| `server.api_version` | string | `v1` | No | API version prefix of `/api/{api_version}/` routes |
| `server.pid` | boolean | `true` | Yes | Create and check the PID file at start (false: none outside containers) |
| `server.daemonize` | boolean | `false` | Yes | Detach from the terminal at start (a service manager is the normal way) |
| `server.baseurl` | string | `/` | No | Path prefix when served below a sub-path; empty or `/` serves from the root |
| `server.token` | string | (generated) | No | Operator token (secret): generated at first run when empty, kept in `secrets.yml` |

#### `config.*`: Directories

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `config.dir` | string | `{config_dir}` | Yes | Configuration directory (`--config`, then `CONFIG_DIR`, then the platform default; the file locates itself through these, so the app never writes this key to the file, and a value an operator writes here is accepted but informational and never used to find the file) |

#### `data.*`: Directories

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `data.dir` | string | `{data_dir}` | Yes | Data directory (`--data`, then `DATA_DIR`, then this key) |
| `data.cve.source` | string | `"https://nvd.nist.gov/feeds/json/cve/2.0"` | No | Base URL of the NVD (NIST National Vulnerability Database) JSON 2.0 data feeds |
| `data.trivy.enabled` | boolean | `false` | No | Aqua Trivy vulnerability database (optional, for container scanning) |
| `data.trivy.source` | string | `"ghcr.io/aquasecurity/trivy-db:2"` | No | Trivy database source (OCI layer, schema version 2) |

#### `cache.*`: Cache

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `cache.dir` | string | `{cache_dir}` | Yes | Cache directory (`--cache`, then `CACHE_DIR`, then this key) |
| `cache.type` | string | `memory` | No | `none`, `memory`, `valkey` or `redis` (use valkey or redis for cluster mode) |
| `cache.url` | string | `""` | No | Connection URL; when set it wins over host, port, password and db |
| `cache.host` | string | `localhost` | No | Individual connection settings (alternative to url) |
| `cache.port` | integer | `6379` | No | Cache port |
| `cache.username` | string | `""` | No | ACL username (Redis 6+) |
| `cache.password` | string | `""` | No | Cache password (secret) |
| `cache.db` | integer | `0` | No | Cache database number |
| `cache.tls` | boolean | `false` | No | TLS settings (for secure connections) |
| `cache.tls_skip_verify` | boolean | `true` | No | true = accept any certificate (self-signed); a set `cache.tls_ca` with no mode stated verifies the certificate instead ("TLS", `verify-full`) |
| `cache.tls_ca` | string | `""` | No | Private CA and client certificate |
| `cache.tls_cert` | string | `""` | No | Client certificate for TLS |
| `cache.tls_key` | string | `""` | No | Client key for TLS |
| `cache.pool_size` | integer | `10` | No | Connection pool |
| `cache.min_idle` | integer | `2` | No | Minimum idle connections |
| `cache.timeout` | duration | `5s` | No | Operation timeout |
| `cache.prefix` | string | `"{project_name}:"` | No | Key prefix to avoid collisions (use unique prefix per app) |
| `cache.ttl` | duration | `1h` | No | TTL of an entry a project writes without naming its own; every content type of "Cache TTL Defaults" keeps its own fixed TTL, which this key never changes |
| `cache.cluster` | boolean | `false` | No | Cluster settings (when using Valkey/Redis Cluster) |
| `cache.cluster_nodes` | list | `[]` | No | e.g., ["node1:6379", "node2:6379", "node3:6379"] |

#### `db.*`: Database

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `db.driver` | string | `sqlite` | Yes | `sqlite`, `libsql`, `postgres`, `mysql` (`mariadb`) or `mssql`; empty keeps the SQLite default (MongoDB is only a project-specific block, never `db.driver`) |
| `db.url` | string | `""` | Yes | Full connection URL; empty uses SQLite at `{db_dir}/server.db`; when set it wins over host, port, name, username and password; `${DATABASE_URL}` ties it to the environment |
| `db.token` | string | `""` | Yes | libSQL auth token (secret, kept in `secrets.yml`; "Secrets File") |
| `db.host` | string | `localhost` | Yes | Database host (remote drivers) |
| `db.port` | string | `""` | Yes | Database port; empty uses the driver default (PostgreSQL `5432`, MySQL and MariaDB `3306`, SQL Server `1433`) |
| `db.name` | string | `{project_name}` | Yes | Database name |
| `db.username` | string | `{project_name}` | Yes | Database user |
| `db.password` | string | `""` | Yes | Database password (secret); `${DB_PASSWORD}` ties it to the environment |
| `db.sslmode` | string | `""` | Yes | `disable`, `prefer`, `require`, `verify-ca` or `verify-full`; empty: TLS only when the connection string asks for it ("TLS") |
| `db.cache.path` | string | `{data_dir}/db/cache.db` | Yes | Local SQLite mirror file kept beside a remote primary database |
| `db.cache.sync_interval` | duration | `30s` | Yes | How often the mirror pulls changes from the remote |
| `db.cache.max_age` | duration | `1h` | Yes | Mirror age after which a read goes to the remote while it is reachable |
| `db.replicas` | list | `[]` | Yes | Downstream replicas (optional); each entry has `name`, `driver`, `url`, `read_only` and the optional boolean `sync` (omitted: inherits `db.sync.enabled`; `false` makes the replica a manual copy outside the change events and acknowledgements; "Downstream replicas") |
| `db.sync.enabled` | boolean | `true` | Yes | Auto-sync between all databases |
| `db.sync.interval` | duration | `5s` | Yes | Sync check interval |
| `db.pool.max_open` | integer | `25` | Yes | Max open connections |
| `db.pool.max_idle` | integer | `5` | Yes | Max idle connections |
| `db.pool.max_lifetime` | duration | `5m` | Yes | Max connection lifetime |
| `db.pool.max_idle_time` | duration | `1m` | Yes | Max idle time before close |
| `db.ssl_ca` | string | `""` | Yes | Private CA (not used by `libsql`) |
| `db.ssl_cert` | string | `""` | Yes | Client certificate path (mutual TLS; not used by `libsql`) |
| `db.ssl_key` | string | `""` | Yes | Client key path (mutual TLS; not used by `libsql`) |

#### `log.*`: Logging

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `log.dir` | string | `{log_dir}` | Yes | Log directory (`--log`, then `LOG_DIR`, then this key) |
| `log.level` | string | `""` | No | `debug`, `info`, `warn` or `error`; empty follows the mode |
| `log.access.type` | string | `apache` | No | Access log layout: `apache` (Combined), `apache_common`, `nginx`, `json` or `custom` |
| `log.access.file` | string | `access.log` | No | Access log file name inside `log.dir` |
| `log.error.file` | string | `error.log` | No | Error log file name inside `log.dir` |
| `log.custom` | string | `""` | No | Format string of the ACCESS log when `log.access.type` is `custom` (`custom` is accepted for the access log only; every other kind keeps the formats of its own row in "Log Files", and a `type: custom` set on another kind is invalid and ignored with one warning, the kind keeping its default). `log.access.custom` wins over this key. When the type is `custom` and both are empty, the access log uses its default layout, `apache`, with ONE warning; a configuration is never rejected for it ("Startup Never Fails") |
| `log.access.custom` | string | `""` | No | The access log's own format string, used when `log.access.type` is `custom`; it wins over `log.custom`; an empty value falls back to `log.custom`, and when both are empty the access log uses `apache` with ONE warning |
| `log.rotate` | string | `weekly,50MB` | No | Rotation policy for every log: any combination the "Rotation Options" table lists (`never`, `daily`, `weekly`, `monthly`, `yearly`, a size alone such as `50MB` or `1GB`, or a time and a size joined by a comma, whichever comes first) |
| `log.keep` | string | `none` | No | Rotated files kept: `none` deletes each file right after rotation, `N` keeps N files, `Nd`, `Nw` and `Nm` keep files for N days, weeks or months, `forever` never deletes ("Retention Options") |
| `log.compress` | boolean | `false` | No | Compress rotated files of every log kind with gzip (only useful when `log.keep` is not `none`); `log.audit.compress` is the only per-kind override (when it is `true` or `false` it wins for the audit log; the other kinds always follow `log.compress`) |
| `log.access.rotate` | string | `monthly` | No | Rotation policy of the access log, overriding `log.rotate` |
| `log.server.type` | string | `text` | No | Server log format |
| `log.error.type` | string | `text` | No | Error log format |
| `log.audit.enabled` | boolean | `true` | No | Write the audit log |
| `log.audit.type` | string | `json` | No | Audit log format |
| `log.audit.rotate` | string | `daily` | No | Rotation policy of the audit log |
| `log.audit.compress` | string | `""` | No | `true` or `false` for the audit log; empty follows `log.compress` (only useful when `log.audit.keep` is not `none`) |
| `log.security.type` | string | `fail2ban` | No | Security log format |
| `log.debug.enabled` | boolean | `false` | No | Debug log has an enabled flag since it's for troubleshooting only |
| `log.debug.type` | string | `text` | No | Debug log format |
| `log.protocol.{service_id}.{log_id}.file` | string | service-conventional filename | No | Unique safe basename inside `log.dir` for the declared service and stream identified by `{service_id}` and `{log_id}`; no path separators or traversal |
| `log.protocol.{service_id}.{log_id}.type` | string | service format default | No | The declared service-stream format; accepted values are the formats documented for that stream in "Protocol Service Logs" |
| `log.syslog.enabled` | boolean | `false` | No | requires a valid address when enabled |
| `log.syslog.forward_debug` | boolean | `false` | No | true also forwards the debug stream to this sink only |
| `log.syslog.address` | string | `""` | No | Syslog target: `host`, `host:port` (an IPv6 literal in brackets, `[::1]:514`) or an absolute Unix socket path; a missing port takes the default of `log.syslog.transport` (UDP and TCP 514, TLS 6514); empty = no syslog |
| `log.syslog.transport` | string | `udp` | No | `udp`, `tcp` or `tls` |
| `log.syslog.app_name` | string | `"{project_name}"` | No | Syslog APP-NAME |
| `log.syslog.facility` | string | `user` | No | Syslog facility |
| `log.syslog.tls_verify_peer` | boolean | `true` | No | Verify the syslog server certificate (TLS only) |
| `log.syslog.tls_ca_file` | string | `""` | No | CA bundle for the syslog server |
| `log.syslog.tls_client_cert_file` | string | `""` | No | Client certificate for mutual TLS to syslog |
| `log.syslog.tls_client_key_file` | string | `""` | No | Client key for mutual TLS to syslog |
| `log.audit.file` | string | `audit.log` | Yes | Audit log file name inside `log.dir`: 1–64 characters of `[A-Za-z0-9._-]`; a name that ends in `.anchor` or equals another log file of the server (`server.log`, `access.log`, `error.log`, `security.log`, `debug.log`) is invalid, because the anchor `{stem}.anchor` or the other stream would share the file |
| `log.audit.keep` | string | `none` | No | none, N, Nd, Nw, Nm, or `forever` (never deleted) ("Audit Log Retention") |
| `log.audit.group` | string | `""` | Yes | System mode: an existing group that may read the audit log; empty = none |
| `log.audit.mask_usernames` | boolean | `false` | No | Mask user names in logs (e-mail addresses are always masked) |
| `log.audit.include_user_agent` | boolean | `true` | No | Add `actor.user_agent` to audit entries that come from a request ("Audit Log Format") |

#### `output.*`: Terminal output

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `output.color` | string | `auto` | No | Color of the server's own terminal output: `auto`, or any truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` overrides it (PART 8) |
| `output.emoji` | string | unset | No | Truthy or falsey forces emojis on or off; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` overrides it (PART 8) |

#### `metrics.*`: Metrics and Loki

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `metrics.loki.url` | string | `""` | No | Full Loki push URL, which MUST end in `/loki/api/v1/push` ("Loki sink"); empty = no Loki forwarding |
| `metrics.loki.token.push` | string | `""` | No | Bearer token sent to Loki on every push (secret, set by the operator, never generated) |
| `metrics.loki.token.pull` | string | `""` | No | Token that protects `/server/metrics/loki` (secret, generated into `secrets.yml` when unset) |
| `metrics.loki.enabled` | boolean | `false` | No | Forward logs to Loki; requires a valid `metrics.loki.url` |
| `metrics.loki.debug` | boolean | `false` | No | true also forwards the debug stream to this sink only |
| `metrics.loki.tenant` | string | `""` | No | Loki tenant ID (`X-Scope-OrgID`) |
| `metrics.loki.username` | string | `""` | No | secret for Basic authentication |
| `metrics.loki.password` | string | `""` | No | secret for Basic authentication |
| `metrics.loki.environment` | string | `""` | No | Value of the `environment` label |
| `metrics.enabled` | boolean | `true` | No | Serve the metrics endpoint |
| `metrics.root.enabled` | boolean | `true` | No | Also serve metrics at the root path |
| `metrics.allow_unauthenticated` | boolean | `false` | No | Skip metrics token checks, for firewalled internal networks only |
| `metrics.prometheus.token` | string | `""` | No | Per-service bearer tokens - generated into secrets.yml when unset |
| `metrics.grafana.token` | string | `""` | No | Bearer token for Grafana scrapes (secret) |
| `metrics.include_system` | boolean | `true` | No | Include system metrics (CPU, memory, disk) |
| `metrics.include_runtime` | boolean | `true` | No | Include runtime metrics |
| `metrics.duration_buckets` | list | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | No | Histogram buckets for request duration (seconds) |
| `metrics.size_buckets` | list | `[100, 1000, 10000, 100000, 1000000, 10000000]` | No | Histogram buckets for request size (bytes) |

#### `ssl.*`: TLS

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `ssl.enabled` | boolean | `false` | Yes | Serve HTTPS directly (false: plain HTTP behind a reverse proxy) |
| `ssl.letsencrypt.enabled` | boolean | `false` | No | Obtain and renew certificates from Let's Encrypt |
| `ssl.cert` | string | `""` | Yes | Manual certificate path (PEM, full chain; user managed, no auto-renewal); when set and loadable the pair is used INSTEAD of auto-detection |
| `ssl.key` | string | `""` | Yes | Manual private-key path (PEM); empty means the key is in the `ssl.cert` file; a key without `ssl.cert` is ignored with ONE warning; a pair that cannot be loaded is ONE warning and auto-detection applies ("Startup Never Fails") |
| `ssl.min_version` | string | `"TLS1.2"` | Yes | TLS1.2, TLS1.3 |
| `ssl.letsencrypt.email` | string | `""` | No | ACME account e-mail; empty uses `contact.admin.email` |
| `ssl.letsencrypt.challenge` | string | `http-01` | No | http-01, tls-alpn-01, dns-01 |
| `ssl.letsencrypt.staging` | boolean | `false` | No | Use staging server for testing |
| `ssl.letsencrypt.domains` | list | `[]` | No | Certificate domains |
| `ssl.letsencrypt.dns_provider` | string | `""` | No | DNS provider ID; used by the `dns-01` challenge only |
| `ssl.letsencrypt.dns_credentials` | map | `{}` | No | ONE flat map of the provider's lego environment variable names to string values (secrets, kept in `secrets.yml`; the one exception is the key file path `DNSUPDATE_TSIG_FILE`, which stays in `server.yml` or a drop-in), for example `DNSUPDATE_TSIG_KEY: "acme"` |

#### `limit.*`: Limits

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `limit.read.requests` | integer | `120` | No | per minute per IP (per token when authenticated) |
| `limit.read.window` | integer | `60` | No | Window in seconds of the `read` class |
| `limit.write.requests` | integer | `10` | No | per minute per IP (per token when authenticated) |
| `limit.write.window` | integer | `60` | No | Window in seconds of the `write` class |
| `limit.health.requests` | integer | `120` | No | per minute per IP (per token when authenticated) (health/status endpoints) |
| `limit.health.window` | integer | `60` | No | Window in seconds of the `health` class |
| `limit.strict.requests` | integer | `10` | No | Token issue, reveal, rotate and revoke: requests per window |
| `limit.strict.window` | integer | `900` | No | Window in seconds of the `strict` class |
| `limit.auth_failures.requests` | integer | `5` | No | Failed authentications per IP before lockout |
| `limit.auth_failures.window` | integer | `900` | No | Window in seconds of the `auth_failures` class |
| `limit.auth_failures.prefix_requests` | integer | `20` | No | Failed comparisons against one token prefix, all IPs together |
| `limit.auth_failures.global_requests` | integer | `1000` | No | failed attempts server-wide |
| `limit.file_upload.requests` | integer | `10` | No | per hour per IP (per authenticated principal and client IP) |
| `limit.file_upload.window` | integer | `3600` | No | Window in seconds of the `file_upload` class |
| `limit.global_burst` | integer | `240` | No | per minute per IP (per token when authenticated) (absolute ceiling across all endpoint types) |
| `limit.max_body_size` | size | `10MB` | No | Largest accepted request body |
| `limit.max_active_requests` | string | `CPU-scaled` | No | Optional override; omitted, it is `max(32, min(4096, logical CPUs × 64))` |
| `limit.read_timeout` | duration | `30s` | No | HTTP read timeout |
| `limit.write_timeout` | duration | `30s` | No | HTTP write timeout |
| `limit.idle_timeout` | duration | `120s` | No | HTTP keep-alive idle timeout |

#### `compression.*`: Compression

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `compression.enabled` | boolean | `true` | No | Compress responses (gzip, brotli) when the client accepts it |
| `compression.level` | integer | `5` | No | Compression level 1-9 |
| `compression.types` | list | `[text/html, text/css, text/javascript, application/json, application/xml]` | No | MIME types to compress |

#### `web.*`: Web

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `web.cors` | string | `"*"` | No | `*` (default: every origin allowed, credentials not allowed, no allow-list is built), `fqdn`, `remote`, an origin list or a mix; empty = no CORS |
| `web.hsts.enabled` | boolean | `true` | No | Send the `Strict-Transport-Security` header |
| `web.hsts.max_age_seconds` | integer | `63072000` | No | HSTS lifetime in seconds (2 years, preload-list eligible) |
| `web.hsts.include_subdomains` | boolean | `true` | No | Add `includeSubDomains` to the HSTS header |
| `web.hsts.preload` | boolean | `true` | No | Add `preload` to the HSTS header |
| `web.reports.rate_limit_per_minute` | integer | `60` | No | Public reports endpoints: refill rate per IP |
| `web.reports.rate_limit_per_ip_burst` | integer | `10` | No | Token-bucket capacity per IP |
| `web.headers.coop` | string | `"unsafe-none"` | No | Modern / privacy / cross-origin headers — see subsections below |
| `web.headers.coep` | string | `"unsafe-none"` | No | Cross-Origin-Embedder-Policy |
| `web.headers.corp` | string | `"cross-origin"` | No | Cross-Origin-Resource-Policy |
| `web.headers.origin_agent_cluster` | boolean | `true` | No | Send the `Origin-Agent-Cluster` header |
| `web.headers.cross_domain_policies` | string | `"none"` | No | X-Permitted-Cross-Domain-Policies |
| `web.headers.dns_prefetch_control` | string | `""` | No | "" = omit (browser default) |
| `web.headers.honor_sec_gpc` | boolean | `true` | No | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing |
| `web.headers.honor_dnt` | boolean | `false` | No | DNT is dead in modern browsers — off by default |
| `web.headers.sec_fetch_validation` | boolean | `true` | No | Reject cross-site state-changing requests on frontend routes only (a CSRF defense layer) |
| `web.headers.server_timing_in_debug_only` | boolean | `true` | No | `true`: Server-Timing is emitted in debug mode only; `false`: it is never emitted, not even in debug mode. The production prohibition is absolute and no value of this key lifts it ("Server-Timing (Debug Mode Only)") |
| `web.headers.clear_site_data_on_logout` | boolean | `true` | No | Send `Clear-Site-Data` on logout |
| `web.headers.clear_site_data_on_account_delete` | boolean | `true` | No | Send `Clear-Site-Data` on the `202` response that queues an account deletion |
| `web.headers.clear_site_data_on_consent_withdrawal` | boolean | `true` | No | Send `Clear-Site-Data` when consent is withdrawn |
| `web.headers.clear_site_data_execution_contexts` | boolean | `false` | No | `true`: token-revocation responses also send `executionContexts`, which reloads open SPA tabs (Forget, which revokes nothing, never does) |
| `web.headers.nel_enabled` | boolean | `true` | No | Send Network Error Logging headers |
| `web.headers.nel_max_age_seconds` | integer | `2592000` | No | NEL `max_age` in seconds (30 days) |
| `web.headers.nel_include_subdomains` | boolean | `true` | No | NEL covers subdomains |
| `web.headers.nel_sample_rate` | number | `1.0` | No | 0.0..1.0 — sample failures to control volume |
| `web.csp.enabled` | boolean | `true` | No | Send the `Content-Security-Policy` header |
| `web.csp.mode` | string | `enforce` | No | enforce \&#124; report-only |
| `web.csp.reports_enabled` | boolean | `true` | No | Accept and store CSP violation reports |
| `web.csp.reports_sample_rate` | number | `1.0` | No | Share of CSP violation reports that are stored, `0.0` to `1.0` |
| `web.robots.allow` | list | `- / - /api` | No | `robots.txt` Allow lines |
| `web.robots.deny` | list | `[]` | No | `robots.txt` Disallow lines |
| `web.security.report_url` | string | `"https://github.com/{project_org}/{project_name}/security/advisories/new"` | No | Primary contact — GitHub private vulnerability reporting |
| `web.security.keyservers` | list | `- keys.openpgp.org` | No | PGP keyservers the security key is published to |
| `web.security.expires` | string | `"{1year}"` | No | Auto-calculated 1 year from generation |
| `web.security.policy` | string | `""` | No | Disclosure policy page body (Markdown, at most 65,536 bytes); empty (or whitespace only) uses the built-in safe-harbor text ("Disclosure policy storage") |
| `web.llms.include_endpoints` | boolean | `true` | No | Auto-generate endpoint list from routes |
| `web.llms.include_schemas` | boolean | `false` | No | Include request/response schemas (verbose) |
| `web.llms.custom_sections` | list | `[]` | No | Sections appended after the generated ones, in this order |
| `web.ui.theme` | string | `dark` | No | Default theme for visitors without a theme cookie |
| `web.ui.accent` | string | `""` | No | Brand color `#RRGGBB`; empty = built-in |
| `web.announcements.enabled` | boolean | `true` | No | Show announcement banners |
| `web.announcements.messages` | list | `[]` | No | List of announcement messages |
| `web.csrf.enabled` | boolean | `true` | No | CSRF protection; disable only for an API-only deployment with no browser forms |
| `web.csrf.secure` | string | `auto` | No | `Secure` flag of the CSRF cookie: `auto` follows the scheme |
| `web.csrf.exempt_paths` | list | `[]` | No | Frontend paths exempt from CSRF (globs); `/api/**` never needs one |

#### `session.*`: Sessions

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `session.admin.cookie_name` | string | `admin_session` | No | Admin session cookie name |
| `session.admin.max_age` | duration | `30d` | No | Absolute admin session lifetime |
| `session.admin.idle_timeout` | duration | `24h` | No | Admin session idle expiry |
| `session.user.cookie_name` | string | `user_session` | No | User session cookie name |
| `session.user.max_age` | duration | `7d` | No | Absolute user session lifetime |
| `session.user.idle_timeout` | duration | `24h` | No | User session idle expiry |
| `session.extend_on_activity` | boolean | `true` | No | Reset the idle timeout on each request |
| `session.secure` | string | `auto` | No | `Secure` flag: `auto` follows the request scheme |
| `session.http_only` | boolean | `true` | No | `HttpOnly` flag of the session cookies |
| `session.same_site` | string | `strict` | No | `strict`, `lax` or `none` |

#### `security.*`: Security

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `security.blocklists.enabled` | boolean | `true` | No | Master enable/disable for all blocklist enforcement |
| `security.blocklists.extra_sources` | list | `[]` | No | Blocklist sources the operator adds (the built-in firehol_level1 is always on) |
| `security.encryption_key` | string | `""` | No | Base64 key (32 bytes) for data at rest; empty = generated at first run (secret) |
| `security.encryption_key_version` | integer | `1` | No | Version of the at-rest key, raised by each rotation; kept in `secrets.yml` next to the key (not a secret itself) |
| `security.encryption_key_rotated_at` | string | `""` | No | RFC 3339 UTC time of the last encryption key rotation, written with the new version in the same `secrets.yml` write; empty until the first rotation (not a secret itself; the Encryption Key page shows it) |
| `security.account_lockout.soft_lock_attempts` | integer | `5` | No | Failed attempts that start a soft lock |
| `security.account_lockout.soft_lock_window` | duration | `15m` | No | Window in which failures count toward a soft lock |
| `security.account_lockout.soft_lock_duration` | duration | `15m` | No | Soft lock length |
| `security.account_lockout.hard_lock_attempts` | integer | `10` | No | Failed attempts that start a hard lock |
| `security.account_lockout.hard_lock_window` | duration | `1h` | No | Window in which failures count toward a hard lock |
| `security.account_lockout.hard_lock_duration` | duration | `1h` | No | Hard lock length |
| `security.account_lockout.permanent_lock_attempts` | integer | `15` | No | Failed attempts that lead to a permanent lock |
| `security.account_lockout.permanent_lock_window` | duration | `24h` | No | Window in which failures lead to a permanent lock |
| `security.password.min_length` | integer | `8` | No | Minimum 8 chars (auto-upgrades to 12 if HIPAA/SOC2 enabled) |
| `security.password.require_uppercase` | boolean | `false` | No | Complexity requirements (auto-enabled if compliance standards active) |
| `security.password.require_lowercase` | boolean | `false` | No | Require a lowercase letter |
| `security.password.require_number` | boolean | `false` | No | Require a digit |
| `security.password.require_special` | boolean | `false` | No | Require a symbol |
| `security.password.max_age_days` | integer | `0` | No | Password expiry (0 = never, auto-sets to 90 if compliance) |
| `security.password.history_count` | integer | `0` | No | Password history (0 = none, auto-sets to 12 if compliance) |
| `security.tokens.default_expiry` | integer | `0` | No | Expiry given to a new token; `0` = never expires (allowed, and the default) |
| `security.tokens.max_expiry` | duration | `365d` | No | Longest expiry a token may be given when it has one; a token with no expiry (`0`) is not capped |
| `security.tokens.rotation_reminder` | duration | `90d` | No | Remind admin to rotate after 90 days |
| `security.allowlist` | list | `[]` | No | A YAML list of IPs and CIDR ranges that bypass blocklists and country blocking. Each entry is an object with a required `cidr` (an IP or a CIDR) and an optional `description`, as in "Allowlist" of PART 12; a bare string entry is accepted as the `cidr` of an entry with no description. An entry whose `cidr` does not parse is invalid and skipped with one warning. The entries of the configuration example are illustrative, never defaults |
| `security.blocklists.auto_update` | boolean | `true` | No | Auto-update all enabled blocklists on schedule |
| `security.blocklists.action` | string | `reject` | No | Action when a blocked IP connects reject = return 403 Forbidden drop = close connection silently (no response) |
| `security.blocklists.log_blocked` | boolean | `true` | No | Log blocked requests |
| `security.blocklists.reject_message` | string | `""` | No | Custom 403 text; empty uses the translated `errors.forbidden` |
| `security.ip_block.enabled` | boolean | `true` | No | Block abusive IPs |
| `security.ip_block.escalation` | boolean | `true` | No | Lengthen the block of a repeat offender |
| `security.ip_block.first_duration` | duration | `1h` | No | First block length |
| `security.ip_block.max_duration` | duration | `7d` | No | Longest block |
| `security.ip_block.history_retention_days` | integer | `90` | No | Days released and expired blocks stay in the history (1-3650) |
| `security.reports.retention_days` | integer | `365` | No | Days closed security reports are kept |
| `security.mfa.enabled` | boolean | `false` | No | Require two-factor authentication for administrators |
| `security.mfa.methods` | list | `[totp, passkey]` | No | Allowed two-factor methods: a YAML list (a JSON array in the API) of `totp` and `passkey`, at least one; only a listed method can be enrolled and counts toward the requirement of `security.mfa.enabled`; an empty list or another value is invalid |

#### `import.*`: Archive import

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `import.max_archive_size` | size | `1G` | No | Largest archive accepted by a user-facing import (only when IDEA.md declares one) |
| `import.max_expanded_size` | size | `4G` | No | Largest total expanded size of an import |
| `import.max_files` | integer | `10000` | No | Most files in an import archive |
| `import.max_file_size` | duration | `512M` | No | Largest single extracted file |
| `import.max_ratio` | integer | `100` | No | Largest expanded-to-compressed ratio (100 = 100:1) |

#### `restore.*`: Restore

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `restore.max_archive_size` | size | `20GB` | No | Largest disaster-recovery archive file |
| `restore.max_expanded_size` | size | `50GB` | No | Largest total size of the expanded base plus incremental |
| `restore.max_files` | integer | `1000000` | No | Most entries in the expansion |
| `restore.max_path_length` | integer | `4096` | No | Longest entry path in bytes |

#### `proxy.*`: Proxy

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `proxy.trusted` | list | `[]` | No | Additional IPs/CIDRs to trust (the always-trusted ranges are never listed here) |
| `proxy.ip_header` | string | `auto` | No | Header that carries the client IP |

#### `url_detection.*`: URL detection

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `url_detection.learning` | boolean | `true` | No | Enable smart domain learning |
| `url_detection.min_samples` | integer | `3` | No | Trusted-proxy requests before a learned host counts (an integer from 1 to 1000; anything else is rejected with `422`) |
| `url_detection.sample_window` | duration | `5m` | No | Time window for pattern analysis (a duration from `1m` to `24h`; anything else is rejected with `422`) |
| `url_detection.log_changes` | boolean | `true` | No | Log domain changes to application log |
| `url_detection.live_reload` | boolean | `true` | No | Allow live reload without restart |

#### `user.*`: Users

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `user.preferences.use_tor_network` | nullable | `null` | No | Per-user Tor outbound: empty inherits `tor.use_network` |
| `user.registration.mode` | string | `open` | No | `open` (self-registration) or `private` (admin adds users) |
| `user.registration.require_email_verification` | boolean | `true` | No | Require a verified e-mail; automatic when SMTP is unavailable |
| `user.registration.email_verify_ttl` | duration | `48h` | No | Verification link lifetime, 1h to 7d |
| `user.registration.allowed_domains` | list | `[]` | No | Email domain restrictions (applies to open mode) Empty = all domains allowed |
| `user.registration.blocked_domains` | list | `[]` | No | Block specific domains |
| `user.registration.invite_expiration` | duration | `7d` | No | Invitation link lifetime: 1h, 6h, 24h, 48h or 7d |
| `user.password_reset_ttl` | duration | `1h` | No | Lifetime of a password reset link |
| `user.roles.available` | list | `- admin - moderator - user` | No | Roles offered to administrators |
| `user.roles.default` | string | `user` | No | Role of a new user |
| `user.tokens.enabled` | boolean | `true` | No | Allow users to generate API tokens |
| `user.tokens.max_per_user` | integer | `5` | No | Maximum tokens per user |
| `user.tokens.expiration_days` | integer | `0` | No | Token expiration (0 = never) |
| `user.profile.allow_avatar` | boolean | `true` | No | Allow users to upload avatars |
| `user.profile.allow_display_name` | boolean | `true` | No | Allow users to set display name |
| `user.profile.allow_bio` | boolean | `true` | No | Allow users to set bio |
| `user.auth.require_2fa` | boolean | `false` | No | Require 2FA for all users ("While MFA is required") |
| `user.auth.allow_2fa` | boolean | `true` | No | Allow 2FA (user choice) |
| `user.roles.permissions_readonly` | list | `- read` | No | Permissions of a read-only role |
| `user.username_blocklist_extra` | list | `[]` | No | Extra reserved user names (list) |
| `user.auth.partial_session_ttl` | duration | `5m` | No | Lifetime of the mid-login `Partial-session` before two-factor completes, for the browser cookie and the API `partial_token` alike (1m-15m) |

#### `org.*`: Organizations

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `org.creation.mode` | string | `open` | No | `open`, `invite`, `admin_only` or `disabled` |
| `org.profile.default_visibility` | string | `public` | No | Visibility of a new organization profile |
| `org.members.default_role` | string | `member` | No | Role of a new member |
| `org.members.require_2fa` | boolean | `false` | No | Members must use two-factor authentication |
| `org.members.allow_invites` | boolean | `true` | No | Owners may invite members |
| `org.tokens.max_expiry_days` | integer | `365` | No | Longest organization token lifetime in days (1-3650) |
| `org.tokens.expiration_days` | integer | `90` | No | Lifetime of an organization token created without `expires_in` (1 to `org.tokens.max_expiry_days`, never above it) |
| `org.invites.expiration_days` | integer | `7` | No | Organization invitation lifetime in days: 1, 7, 14 or 30 |

#### `auth.*`: External authentication

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `auth.oidc.enabled` | boolean | `false` | No | OIDC family switch; each provider also has `enabled` |
| `auth.oidc.providers` | list | `[]` | No | OIDC providers (list) (the providers of the configuration example are illustrative) |
| `auth.ldap.enabled` | boolean | `false` | No | LDAP family switch; each provider also has `enabled` |
| `auth.ldap.providers` | list | `[]` | No | LDAP providers (list) (the providers of the configuration example are illustrative) |
| `auth.saml.enabled` | boolean | `false` | No | SAML family switch; each provider also has `enabled` |
| `auth.saml.providers` | list | `[]` | No | SAML providers (list) (the providers of the configuration example are illustrative) |

#### `notify.*`: Notifications

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `notify.email.smtp_host` | string | `""` | No | SMTP host; empty autodetects a local server |
| `notify.email.smtp_port` | integer | `587` | No | SMTP port |
| `notify.email.smtp_username` | string | `""` | No | SMTP user |
| `notify.email.smtp_password` | string | `""` | No | SMTP password (secret) |
| `notify.email.smtp_tls` | string | `auto` | No | `auto`, `starttls`, `tls` or `none` |
| `notify.email.from_name` | string | `""` | No | Sender name; empty = the application title |
| `notify.email.from_email` | string | `""` | No | Sender address; empty = `no-reply@{fqdn}` |
| `notify.database_error.enabled` | boolean | `true` | No | Notify on repeated database errors |
| `notify.database_error.failures` | integer | `3` | No | Failures before notifying |
| `notify.database_error.repeat` | duration | `24h` | No | Minimum time between repeats |
| `notify.disk_low.enabled` | boolean | `true` | No | Notify when free disk space is low |
| `notify.disk_low.threshold_percent` | integer | `85` | No | Used-space percent that triggers it |
| `notify.disk_low.repeat` | duration | `24h` | No | Minimum time between repeats |
| `notify.webui.position` | string | `top-right` | No | Toast position |
| `notify.webui.duration` | integer | `3` | No | Success and info toast seconds (0 = manual) |
| `notify.webui.warning_duration` | integer | `5` | No | Warning toast seconds (0 = manual) |
| `notify.email.events_startup` | boolean | `false` | No | E-mail on startup |
| `notify.email.events_shutdown` | boolean | `false` | No | E-mail on shutdown |
| `notify.email.events_backup_complete` | boolean | `false` | No | E-mail on backup complete |
| `notify.email.events_backup_failed` | boolean | `true` | No | E-mail on backup failed |
| `notify.email.events_ssl_expiring` | boolean | `true` | No | E-mail on ssl expiring |
| `notify.email.events_ssl_renewed` | boolean | `false` | No | E-mail on ssl renewed |
| `notify.email.events_ssl_renewal_failed` | boolean | `true` | No | E-mail on ssl renewal failed |
| `notify.email.events_login_alert` | boolean | `true` | No | E-mail on login alert |
| `notify.email.events_security_alert` | boolean | `true` | No | E-mail on security alert |
| `notify.email.events_scheduler_error` | boolean | `true` | No | E-mail on scheduler error |
| `notify.email.events_password_changed` | boolean | `true` | No | E-mail on password changed |
| `notify.email.events_token_regenerated` | boolean | `true` | No | E-mail on token regenerated |
| `notify.email.events_update_available` | boolean | `false` | No | E-mail on update available |
| `notify.email.events_update_installed` | boolean | `true` | No | E-mail on update installed |
| `notify.email.events_update_failed` | boolean | `true` | No | E-mail on update failed |
| `notify.email.events_update_staged` | boolean | `true` | No | E-mail on update staged |
| `notify.email.events_welcome` | boolean | `true` | No | E-mail on welcome |
| `notify.retention_days` | integer | `30` | No | Days a notification stays in the center (1-3650) |
| `notify.email.ssl_expiring_days` | integer | `7` | No | Largest urgent rung that is e-mailed: 7, 3 or 1 |

#### `contact.*`: Contacts

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `contact.admin.email` | string | `"webmaster@{fqdn}"` | No | Server-internal recipient (RFC 2142 role mailbox, never public); empty is the same as unset. The first Server Admin's e-mail replaces it on first install. |
| `contact.admin.webhooks_telegram` | string | `""` | No | Telegram webhook URL for admin contact messages |
| `contact.admin.webhooks_discord` | string | `""` | No | Discord webhook URL for admin contact messages |
| `contact.admin.webhooks_slack` | string | `""` | No | Slack webhook URL for admin contact messages |
| `contact.admin.webhooks_generic` | string | `""` | No | Generic webhook URL for admin contact messages |
| `contact.security.email` | string | `"security@{fqdn}"` | No | RFC 2142 standard role mailbox |
| `contact.security.webhooks_telegram` | string | `""` | No | Telegram webhook URL for security contact messages |
| `contact.security.webhooks_discord` | string | `""` | No | Discord webhook URL for security contact messages |
| `contact.security.webhooks_slack` | string | `""` | No | Slack webhook URL for security contact messages |
| `contact.security.webhooks_generic` | string | `""` | No | Generic webhook URL for security contact messages |
| `contact.abuse.email` | string | `""` | No | RFC 2142 standard role mailbox is abuse@{fqdn} — opt in explicitly |
| `contact.abuse.webhooks_telegram` | string | `""` | No | Telegram webhook URL for abuse contact messages |
| `contact.abuse.webhooks_discord` | string | `""` | No | Discord webhook URL for abuse contact messages |
| `contact.abuse.webhooks_slack` | string | `""` | No | Slack webhook URL for abuse contact messages |
| `contact.abuse.webhooks_generic` | string | `""` | No | Generic webhook URL for abuse contact messages |
| `contact.dpo.name` | string | `""` | No | Data protection officer name |
| `contact.dpo.email` | string | `""` | No | Data protection officer e-mail |
| `contact.general.email` | string | `""` | No | General contact e-mail; empty means there is no PUBLIC general address (`{api_contact}` is omitted and the privacy page's DPO fallback shows no address) while delivery to the `general` recipient still goes to `contact.admin.email` ("Resolution Order Per Role") |
| `contact.general.webhooks_telegram` | string | `""` | No | Telegram webhook URL for general contact messages |
| `contact.general.webhooks_discord` | string | `""` | No | Discord webhook URL for general contact messages |
| `contact.general.webhooks_slack` | string | `""` | No | Slack webhook URL for general contact messages |
| `contact.general.webhooks_generic` | string | `""` | No | Generic webhook URL for general contact messages |

#### `scheduler.*`: Scheduler

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `scheduler.geoip_update.enabled` | boolean | `true` | No | Run the geoip update task |
| `scheduler.geoip_update.schedule` | string | random minute on Sunday from 03:00 to 05:59, saved at first run ("Randomized start time") | No | Cron expression or `@every {duration}` |
| `scheduler.geoip_update.retry_on_fail` | boolean | `true` | No | Retry the geoip update task after a failure |
| `scheduler.geoip_update.retry_delay` | duration | `1h` | No | Wait before the retry |
| `scheduler.blocklist_update.enabled` | boolean | `true` | No | Run the blocklist update task |
| `scheduler.blocklist_update.schedule` | string | random minute from 03:00 to 05:59, saved at first run ("Randomized start time") | No | Cron expression or `@every {duration}` |
| `scheduler.blocklist_update.retry_on_fail` | boolean | `true` | No | Retry the blocklist update task after a failure |
| `scheduler.blocklist_update.retry_delay` | duration | `1h` | No | Wait before the retry |
| `scheduler.cve_update.enabled` | boolean | `true` | No | Run the cve update task |
| `scheduler.cve_update.schedule` | string | random minute from 03:00 to 05:59, saved at first run ("Randomized start time") | No | Cron expression or `@every {duration}` |
| `scheduler.cve_update.retry_on_fail` | boolean | `true` | No | Retry the cve update task after a failure |
| `scheduler.cve_update.retry_delay` | duration | `5m` | No | Wait before the retry |
| `scheduler.log_rotation.enabled` | boolean | `true` | No | Run the log rotation task |
| `scheduler.log_rotation.schedule` | string | `"0 0 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.session_cleanup.enabled` | boolean | `true` | No | Run the session cleanup task |
| `scheduler.session_cleanup.schedule` | string | `"@every 15m"` | No | Cron expression or `@every {duration}` |
| `scheduler.token_cleanup.enabled` | boolean | `true` | No | Run the token cleanup task |
| `scheduler.token_cleanup.schedule` | string | `"@every 15m"` | No | Cron expression or `@every {duration}` |
| `scheduler.backup_daily.enabled` | boolean | `true` | No | Run the backup daily task |
| `scheduler.backup_daily.schedule` | string | `"0 2 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.ssl_renewal.enabled` | boolean | `true` | No | Run the ssl renewal task |
| `scheduler.ssl_renewal.schedule` | string | `"0 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.healthcheck_self.enabled` | boolean | `true` | No | Run the healthcheck self task |
| `scheduler.healthcheck_self.schedule` | string | `"@every 5m"` | No | Cron expression or `@every {duration}` |
| `scheduler.tor_health.enabled` | boolean | `true` | No | Run the tor health task |
| `scheduler.tor_health.schedule` | string | `"@every 10m"` | No | Cron expression or `@every {duration}` |
| `scheduler.timezone` | string | `America/New_York` | No | Timezone of scheduled tasks |
| `scheduler.catch_up_window` | duration | `1h` | No | Catch-up window |
| `scheduler.cookie_key_rotation.schedule` | string | `"20 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.update_check.schedule` | string | random minute from 03:00 to 05:59, saved at first run ("Randomized start time") | No | Cron expression or `@every {duration}` |
| `scheduler.update_check.enabled` | boolean | `true` | No | Run the update check task |
| `scheduler.public_ip_refresh.schedule` | string | `"@every 12h"` | No | Cron expression or `@every {duration}` |
| `scheduler.public_ip_refresh.enabled` | boolean | `true` | No | Run the public ip refresh task |
| `scheduler.keyserver_retry.schedule` | string | `"@every 15m"` | No | Cron expression or `@every {duration}` |
| `scheduler.keyserver_retry.enabled` | boolean | `true` | No | Run the keyserver retry task |
| `scheduler.backup_hourly.schedule` | string | `"@hourly"` | No | Cron expression or `@every {duration}` |
| `scheduler.backup_hourly.enabled` | boolean | `false` | No | Run the backup hourly task |
| `scheduler.custom_domain_verification.enabled` | boolean | `true` | No | Run the custom domain verification task |
| `scheduler.custom_domain_verification.schedule` | string | `"*/15 * * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.custom_domain_ssl_renewal.enabled` | boolean | `true` | No | Run the custom domain ssl renewal task |
| `scheduler.custom_domain_ssl_renewal.schedule` | string | `"0 4 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.custom_domain_cleanup.enabled` | boolean | `true` | No | Run the custom domain cleanup task |
| `scheduler.custom_domain_cleanup.schedule` | string | `"0 5 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.database_check.enabled` | boolean | `true` | No | Run the database check task |
| `scheduler.database_check.schedule` | string | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.disk_check.enabled` | boolean | `true` | No | Run the disk check task |
| `scheduler.disk_check.schedule` | string | `"@every 5m"` | No | Cron expression or `@every {duration}` |
| `scheduler.security_cleanup.enabled` | boolean | `true` | No | Run the security cleanup task |
| `scheduler.security_cleanup.schedule` | string | `"30 3 * * *"` | No | Cron expression or `@every {duration}` |
| `scheduler.ip_block_cleanup.enabled` | boolean | `true` | No | Run the ip block cleanup task |
| `scheduler.ip_block_cleanup.schedule` | string | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.health_probe.enabled` | boolean | `true` | No | Run the health probe task |
| `scheduler.health_probe.schedule` | string | `"@every 30s"` | No | Cron expression or `@every {duration}` |
| `scheduler.i2p_health.enabled` | boolean | `true` | No | Run the i2p health task |
| `scheduler.i2p_health.schedule` | string | `"@every 10m"` | No | Cron expression or `@every {duration}` |
| `scheduler.privacy_request_worker.enabled` | boolean | `true` | No | Run the privacy request worker task (PART 34 only) |
| `scheduler.privacy_request_worker.schedule` | string | `"@every 1m"` | No | Cron expression or `@every {duration}` (PART 34 only) |
| `scheduler.privacy_request_cleanup.enabled` | boolean | `true` | No | Run the privacy request cleanup task (PART 34 only) |
| `scheduler.privacy_request_cleanup.schedule` | string | `"45 3 * * *"` | No | Cron expression or `@every {duration}` (PART 34 only) |
| `scheduler.cluster_heartbeat.enabled` | boolean | `true` | No | Run the cluster heartbeat task (cluster mode only) |
| `scheduler.cluster_heartbeat.schedule` | string | `"@every 30s"` | No | Cron expression or `@every {duration}` |
| `scheduler.cluster_prune.enabled` | boolean | `true` | No | Run the cluster prune task (cluster mode only) |
| `scheduler.cluster_prune.schedule` | string | `"@every 1m"` | No | Cron expression or `@every {duration}` |
| `scheduler.saml_cert_rotation.enabled` | boolean | `true` | No | Run the saml cert rotation task (only with a SAML provider) |
| `scheduler.saml_cert_rotation.schedule` | string | `"30 3 * * *"` | No | Cron expression or `@every {duration}` |

#### `maintenance.*`: Maintenance

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `maintenance.self_healing.retry_interval` | duration | `30s` | No | Time between recovery attempts |
| `maintenance.self_healing.max_attempts` | integer | `0` | No | Attempts before giving up; 0 = unlimited |
| `maintenance.cleanup.disk_threshold` | integer | `90` | No | Start cleanup above this used-disk percent |
| `maintenance.cleanup.log_retention_days` | integer | `7` | No | Days of logs kept by cleanup |
| `maintenance.notify.on_enter` | boolean | `true` | No | Email when maintenance mode starts (the `maintenance_entered` template, to `contact.admin.email`; needs email configured) |
| `maintenance.notify.on_exit` | boolean | `true` | No | The one switch of the `maintenance_recovered` email, sent to `contact.admin.email` when the server leaves maintenance mode (needs email configured); it gates no other notification, and the `server.maintenance_exited` audit event is written either way |

#### `backup.*`: Backup

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `backup.dir` | string | `{backup_dir}` | Yes | Backup directory (`--backup`, then `BACKUP_DIR`, then this key) |
| `backup.encryption.enabled` | boolean | `false` | No | Derived and read-only: `true` exactly when a backup password is set, so it is `false` until the operator sets one (the password is optional) |
| `backup.retention.max_backups` | integer | `1` | No | Most backups kept (1-365) |
| `backup.retention.keep_weekly` | integer | `0` | No | Weekly backups kept (0-52) |
| `backup.retention.keep_monthly` | integer | `0` | No | Monthly backups kept (0-12) |
| `backup.retention.keep_yearly` | integer | `0` | No | Yearly backups kept (0-10) |
| `backup.retention.max_total_size` | string | `"10%"` | No | Hard cap on the total size of all backups |
| `backup.encryption.password` | string | `""` | No | Backup encryption password (secret); setting it turns encryption on |

#### `cli.*`: CLI distribution

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `cli.binary_download.dir` | string | `{data_dir}/cli` | Yes | Directory holding the release files the server distributes (a directory: a change needs a restart) |
| `cli.binary_download.require_auth` | boolean | `false` | No | `true`: the CLI binary download needs an `Authorization: Bearer` token; `false`: it is public |

#### `update.*`: Updates

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `update.branch` | string | `stable` | No | Release channel |
| `update.auto_install` | boolean | `false` | No | Install updates the update check finds (false: notify only) |
| `update.defer_days` | integer | `0` | No | Adopt a release only after it is this many days old (0-365) |
| `update.cli_min_version` | string | `""` | No | Lowest CLI version the server accepts; empty = no minimum |
| `update.agent_min_version` | string | `""` | No | Lowest agent version the server accepts; empty = no minimum |

#### `tor.*`: Tor

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `tor.enabled` | boolean | `true` | No | Truthy or falsy: start the hidden service when the `tor` binary exists; false never starts Tor |
| `tor.contact_email` | string | `""` | No | E-mail shown on Tor responses; empty = none |
| `tor.binary` | string | `""` | No | Path to Tor binary (auto-detected if empty) Leave empty for auto-detection (recommended) |
| `tor.expose` | boolean | `false` | No | Publish the `.onion` address in `/api/autodiscover` |
| `tor.use_network` | boolean | `false` | No | Send outbound requests through Tor |
| `tor.allow_user_preference` | boolean | `true` | No | Allow users to set their own Tor network preference |

#### `i2p.*`: I2P

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `i2p.enabled` | boolean | `false` | No | Truthy or falsy; the default is true in an application container and false elsewhere |
| `i2p.expose` | boolean | `false` | No | Publish the `.b32.i2p` address in `/api/autodiscover` |
| `i2p.binary` | string | `""` | No | Path of `i2pd`; empty = detect |
| `i2p.sam_address` | string | `""` | No | External SAM bridge `host:port`, used only when no `i2pd` binary exists |

#### `geoip.*`: GeoIP

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `geoip.deny_countries` | list | `[]` | No | Block these ISO country codes |
| `geoip.allow_countries` | list | `[]` | No | Allow only these ISO country codes (wins over deny) |
| `geoip.unknown_behavior` | string | `allow` | No | `allow` or `block` for a request whose successful lookup finds no country (`UNKNOWN`); independent of the country allowlist, so `allow` keeps those requests unrestricted even when an allowlist is set |
| `geoip.tor_behavior` | string | `allow` | No | `allow` or `block` for Tor requests: the requests classified by "Tor Request Detection" (the `Host` matches `tor.onion_address`); no exit-node list is used |
| `geoip.content_restrictions` | map | `{}` | No | Map of ISO country code to restricted content IDs |
| `geoip.presets` | map | `{}` | No | Named country lists reused in allow and deny |

#### `privacy.*`: Privacy

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `privacy.data.sold` | boolean | `false` | No | Declare that user data is sold (true selects the sale notice) |
| `privacy.data.stored_on_server` | boolean | `true` | No | Where is user data stored? All data on this server (not third-party cloud) |
| `privacy.data.sharing` | list | `[{condition: analytics, when: "Tracking configured (tracking.type set) AND user consents", data: "Page views, browser type, country; the provider also receives the visitor's IP address, because the visitor's browser contacts it"}, {condition: email, when: "SMTP configured for sending emails", data: "Email address, message content"}, {condition: user_initiated, when: "User explicitly shares content (social buttons, exports)", data: "Whatever user chooses to share"}]` | No | When data MAY be shared with third parties |
| `privacy.retention.period` | string | `"Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months."` | No | How long user data is kept (shown on privacy page) |
| `privacy.retention.export_available` | boolean | `true` | No | Can users export their data? |
| `privacy.retention.deletion_available` | boolean | `true` | No | Can users delete their account? |
| `privacy.consent.show_until_acknowledged` | boolean | `true` | No | Show the banner until the visitor acts |
| `privacy.consent.message` | string | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold."` | No | Non-essential cookies and tracking are OPT-IN |
| `privacy.consent.message_if_sold` | string | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy."` | No | Banner message when `privacy.data.sold` is `true` (dynamic) |
| `privacy.consent.policy_text` | string | `"Privacy Policy"` | No | Privacy policy link |
| `privacy.consent.policy_url` | string | `"/server/privacy"` | No | Privacy policy URL |
| `privacy.consent.policy_version` | string | `"1"` | No | Policy version recorded with every consent event |
| `privacy.consent.buttons_decline` | string | `"Decline"` | No | Decline button text |
| `privacy.consent.buttons_accept` | string | `"I Agree"` | No | Accept button text |
| `privacy.consent.show_preferences` | boolean | `true` | No | Show "Manage Preferences" link for granular control |
| `privacy.consent.preferences_text` | string | `"Manage Preferences"` | No | Preferences link text |
| `privacy.cookies.preferences_enabled` | boolean | `true` | No | Offer the preferences cookie category |
| `privacy.cookies.analytics_enabled` | boolean | `true` | No | Offer the analytics cookie category |
| `privacy.third_party.services` | list | `[]` | No | Third-party services declared to visitors (list) |

#### `compliance.*`: Compliance

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `compliance.gdpr` | boolean | `false` | No | All disabled by default - enable individually |
| `compliance.ccpa` | boolean | `false` | No | Declare CCPA compliance |
| `compliance.hipaa` | boolean | `false` | No | Declare HIPAA compliance |
| `compliance.soc2` | boolean | `false` | No | Declare SOC2 compliance |
| `compliance.pci_dss` | boolean | `false` | No | Declare PCI_DSS compliance |
| `compliance.iso27001` | boolean | `false` | No | Declare ISO27001 compliance |
| `compliance.fedramp` | boolean | `false` | No | Declare FEDRAMP compliance |
| `compliance.lgpd` | boolean | `false` | No | Declare LGPD compliance |
| `compliance.pipeda` | boolean | `false` | No | Declare PIPEDA compliance |
| `compliance.appi` | boolean | `false` | No | Declare APPI compliance |
| `compliance.pdpa` | boolean | `false` | No | Declare PDPA compliance |

#### `tracking.*`: Tracking

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `tracking.type` | string | `""` | No | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare` or `none` |
| `tracking.id` | string | `""` | No | Tracking/Site ID (format depends on type) |
| `tracking.url` | string | `""` | No | Self-hosted analytics URL (required for matomo, piwik, owa, umami) |

#### `third_party.*`: Third-party services

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `third_party.maps.enabled` | boolean | `false` | No | The project's source sets the default |
| `third_party.maps.provider` | string | `openstreetmap` | No | openstreetmap or custom |
| `third_party.maps.tile_url` | string | `"https://tile.openstreetmap.org/{z}/{x}/{y}.png"` | No | Map tile URL template |
| `third_party.maps.attribution` | string | `"© OpenStreetMap contributors"` | No | Map attribution text |
| `third_party.maps.proxy` | boolean | `false` | No | `true`: the server fetches the tiles and no browser contacts the provider (required for Tor and I2P visitors) |
| `third_party.maps.geocoder_url` | string | `"https://nominatim.openstreetmap.org"` | No | Geocoder URL |

#### `branding.*`: Branding

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `branding.title` | string | `{app_name}` | No | The application name shown everywhere (brand, page titles, About, email `{app_name}`): the IDEA.md project variable `app_name` (the display name, for example `Jokes API`; `project_name` when `app_name` is absent), never the lowercase slug unless that is the display name; setting the key overrides it |
| `branding.tagline` | map | `""` | No | Short slogan: one string, or a map of language tag to string |
| `branding.description` | string | `""` | No | Longer description for page metadata (meta and OpenGraph description, manifest, `llms.txt`, health); it never replaces the visible About content, which comes from IDEA.md |
| `branding.favicon` | string | `""` | No | https URL, data |
| `branding.logo` | string | `""` | No | https URL, data |
| `branding.content.{name}.format` | string | `md` | No | `md` (default), `html` or `txt`; `header` and `footer` are `html` only. `{name}` is `header`, `about`, `privacy`, `terms` or `footer` ("Page Content") |
| `branding.content.{name}.body` | string | (empty) | No | One string for every language, or a map from language code to string with an optional `default` key (`{ default: ..., fr: ... }`); empty or absent means no entry: the built-in content alone |

#### `seo.*`: SEO

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `seo.keywords` | list | `[]` | No | Meta keywords (list) |
| `seo.author` | string | `""` | No | Author/organization name |
| `seo.og_image` | string | `""` | No | OpenGraph image URL for social sharing |
| `seo.twitter_handle` | string | `""` | No | Twitter @handle for cards |
| `seo.title_separator` | string | `" - "` | No | Separator between the title and the tagline in <title> |
| `seo.meta_tags` | map | `{}` | No | Extra <meta name="..." content="..."> tags |
| `seo.canonical` | string | `""` | No | Absolute https URL that replaces the request origin in canonical and og:url links |
| `seo.noindex` | boolean | `false` | No | true = every page is marked noindex,nofollow (a private instance) |
| `seo.opengraph.enabled` | boolean | `true` | No | false = no og:* tags |
| `seo.opengraph.type` | string | `website` | No | og:type |
| `seo.opengraph.site_name` | string | `""` | No | og:site_name |
| `seo.twitter.enabled` | boolean | `true` | No | false = no twitter:* tags |
| `seo.twitter.card` | string | `summary_large_image` | No | summary or summary_large_image |
| `seo.twitter.creator` | string | `""` | No | @handle of the content creator |
| `seo.verification.google` | string | `""` | No | Google Search Console verification code |
| `seo.verification.bing` | string | `""` | No | Bing Webmaster Tools |
| `seo.verification.yandex` | string | `""` | No | Yandex Webmaster |
| `seo.verification.baidu` | string | `""` | No | Baidu Webmaster |
| `seo.verification.pinterest` | string | `""` | No | Pinterest verification |
| `seo.verification.facebook` | string | `""` | No | Facebook domain verification |
| `seo.verification.custom` | list | `[]` | No | Custom meta tags (see below) |
| `seo.sitemap.max_urls` | integer | `50000` | No | Sitemap protocol limit |
| `seo.sitemap.include_images` | boolean | `false` | No | Add <image:image> entries for each page's images (see "Sitemap images") |
| `seo.feed.max_items` | integer | `50` | No | Entries per feed |
| `seo.feed.title` | string | `""` | No | Channel/feed title |

#### `page.*`: Pages

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `page.contact.enabled` | boolean | `true` | No | Enable the report form (security, abuse, DMCA, privacy) |
| `page.contact.captcha` | string | `simple` | No | Captcha type: `simple`, `recaptcha` or `hcaptcha` |
| `page.contact.captcha_site_key` | string | `""` | No | Provider keys, required only for recaptcha and hcaptcha (ignored for simple) |
| `page.contact.captcha_secret_key` | string | `""` | No | Captcha secret (secret) |
| `page.contact.success_message` | string | `"Thank you for your message. We'll respond soon."` | No | Success message after form submission |
| `page.help.content` | string | `""` | No | Help page content (markdown supported) Project-specific - must be defined per application |
| `page.help.mcp` | string | `""` | No | MCP help section (#project), appended after the base MCP help sections |

#### `i18n.*`: Languages

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `i18n.default_language` | string | `en` | No | Language used when the visitor has no preference |
| `i18n.available_languages` | list | `[en, es, fr, de, it, ar]` | No | Languages offered in the language picker (enabled languages); the shown default is the required minimum, and every extra locale the project embeds and registers is added to it |

#### `features.*`: Feature settings

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `features.custom_domains.max_domains_per_user` | integer | `5` | No | Domains per user (0 = unlimited) |
| `features.custom_domains.max_domains_per_org` | integer | `20` | No | Domains per organization (0 = unlimited) |
| `features.custom_domains.require_ssl` | boolean | `true` | No | Require TLS on every custom domain |
| `features.custom_domains.allow_apex` | boolean | `true` | No | Allow apex domains |
| `features.custom_domains.allow_wildcard` | boolean | `false` | No | Allow wildcard domains |
| `features.custom_domains.verification_ttl` | duration | `24h` | No | Verification token lifetime |
| `features.custom_domains.reserved` | list | `["localhost", "*.local", "*.test", "*.example", "*.invalid"]` | No | Domains that cannot be used (list) |
| `features.custom_domains.blocked_patterns` | list | `- ".*\\.(gov\|mil\|edu)$"` | No | Domain regexes that cannot be used (list) |

#### `debug.*`: Debug

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `debug.pprof` | boolean | `true` | No | Serve pprof under `/debug/pprof/` in debug mode |
| `debug.log_queries` | boolean | `true` | No | Log SQL queries in debug mode |
| `debug.log_cache` | boolean | `true` | No | Log cache operations in debug mode |
| `debug.log_bodies` | boolean | `false` | No | Log request and response bodies in debug mode |
| `debug.max_body_log_size` | size | `10KB` | No | Largest body logged |
| `debug.block_profile_rate` | integer | `1` | No | Block profile rate (0 = off) |
| `debug.mutex_profile_fraction` | integer | `1` | No | Mutex profile fraction (0 = off) |
| `debug.runtime_endpoints` | boolean | `true` | No | Serve runtime endpoints in debug mode |

#### `healthz.*`: Health

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `healthz.root.enabled` | boolean | `false` | No | Also mount `/healthz` on the same handler as `/server/healthz` |

#### `cluster.*`: Cluster

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `cluster.prune_after` | duration | `1h` | No | Remove a node with no heartbeat for this long; 0 = never |
