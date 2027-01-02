# Security

## Authentication & Identity

- Passwords are hashed with Argon2id; bearer tokens are stored as SHA-256 hashes.
- Server Admins and Regular Users remain separate identities and database records.
- Credentials and cryptographic secrets are not returned by APIs or written to logs.

Configured OIDC providers can authenticate both account types through the
server-rendered sign-in flow; native clients have a one-time-code exchange
flow. SAML providers support SP-initiated browser and native-client login,
signed assertion validation, public SP metadata, and signed single logout.
LDAP authentication uses validated TLS and external account mapping. See
[Integrations](integrations.md#identity-and-account-security) for the
supported flows and provider-management limits.

## Public health and discovery

`GET /server/healthz` and its API aliases return the configured health
representation. A `503` response means a required service is unavailable or
the application is in maintenance; overlay failures are reported without
bringing down the clearnet server. `GET /api/autodiscover` publishes client
and binary discovery metadata, not secrets or configuration values. See the
[API reference](api.md#health-and-discovery) for negotiated formats.

## HTTP access-policy notifications

Explicit HTTP access policies, including configured blocklists and GeoIP
restrictions, can reject requests with `403`. When that happens, the security
webhook receives a summary-only `policy_hit` event. It contains no client
address, request URL or path, or DNS query name. DNS queries are logged and
audited through the DNS query-log path and never trigger policy-hit webhooks.

## Security reporting

Browser CSP, NEL, deprecation, intervention, crash, and frontend error reports
are accepted by anonymous, per-IP rate-limited POST sinks at
`/api/{api_version}/server/reports/{name}`. The server applies a report-type
allow-list and sanitizes fields before writing to the security or server log;
it does not echo report data, correlate it with an account, or store it in the
application database. See the [API reference](api.md#browser-reports) and
[configuration reference](configuration.md#web-policy) for endpoints and
sampling controls.

- `GET /.well-known/security.txt` serves the RFC 9116 reporting contacts and expiry.
- `GET /server/security` shows the configured reporting channels and disclosure resources.
- `GET /server/security/policy` publishes the coordinated-disclosure policy.
- `GET /server/security/thanks` lists researchers whose disclosures were published.
- `GET /server/dpo` shows the public data-protection contact and privacy page
  link; when no public address is available, it links to the security contact
  information.
- `GET /api/v1/server/security`, `/policy`, and `/thanks` provide JSON mirrors.
- `GET /.well-known/pgp-key.asc` serves the project public key when a keypair is configured.
- `GET /.well-known/security.txt` adds the key fingerprint comment and `Encryption` URL while that keypair is active; the key is also published to configured keyservers with durable retry state.
- `GET /server/security/report/{tracking_id}?token=…` returns only the researcher's status, comment, and expected disclosure date; the token is limited to one use per UTC day.

Security report bodies use the active project OpenPGP key when present and AES-256-GCM otherwise. Researcher contact details always use AES-256-GCM. A researcher supplied OpenPGP key protects the acknowledgment email, which contains only the tracking ID and status URL.

Server Admins manage reports under `/server/{admin_path}/security/reports`. Opening a report decrypts its stored contents only for that authenticated request and writes a content-free audit event. Status updates move forward through `received`, `triaged`, `confirmed`, `patching`, and `disclosed`, or terminate as `wont_fix`. Disclosure updates create the acknowledgment record in the same database transaction. The policy editor is at `/server/{admin_path}/security/policy`; acknowledgments are managed at `/server/{admin_path}/security/thanks`.

The keypair page at `/server/{admin_path}/security/keypair` supports generation, rotation, keyserver republishing, public-key download, private-key import, and decrypted private-key export. Import and private-key export require administrator password confirmation. A private-key export also requires a reason and is limited to one download per admin per hour; the audit record contains the admin, client IP, and reason. Rotation re-encrypts retained PGP report bodies transactionally and retains the prior encrypted private key for 30 days. Imported keys must match the configured identity unless the admin explicitly confirms the mismatch.

The project OpenPGP keypair at `/server/{admin_path}/security/keypair` encrypts retained vulnerability reports and the full report email sent to the configured `contact.security.email` address. When the project key is unavailable, the server uses AES-256-GCM with `security.encryption_key` and labels the encrypted message as a fallback. If the security contact is explicitly empty, the admin contact receives a summary with the tracking ID and export instructions; it never receives the report body. The researcher acknowledgment is separate and is encrypted to the researcher's submitted key when one was supplied.

Closed reports are removed by the daily `security_cleanup` scheduler task after `security.reports.retention`; open reports are retained. A retired OpenPGP private key is removed 30 days after rotation. `keyserver_retry` retries transient publication failures every 15 minutes, using `security/keyservers.state` so success and retry state survive restarts. CAPTCHA challenges expire after ten minutes and are removed by `token_cleanup`.

Backups include `security/pgp.pub.asc`, `security/pgp.priv.asc.enc`, and `security/keyservers.state` whenever present. Restore writes the private key and state with owner-only permissions, then publishes the restored public key only where the restored keyserver state does not already record successful publication.

The GitHub private vulnerability reporting URL is the primary channel for
source-code vulnerabilities. A deployment's security-report form is included
when enabled. The optional security email is a secondary contact and is read
from the live `contact.security.email` configuration; the admin email
is never published. Security form links use a deterministic HMAC identifier
that rotates every 48 hours and accepts the preceding window during transition.

## Well-Known namespace

| Path | Availability | Purpose |
|---|---|---|
| `/.well-known/security.txt` | Always, with configured contacts | RFC 9116 vulnerability-reporting contact and policy expiry. |
| `/.well-known/pgp-key.asc` | When the project OpenPGP keypair is configured | Public key used for encrypted vulnerability reports. |
| `/.well-known/llms.txt` | Always | Public machine-readable project and endpoint discovery. |

The application does not currently publish WebFinger or native mobile app
association files. Unknown well-known paths do not enable an integration.

## Transport Security

- Let's Encrypt HTTP-01 (port 80) and TLS-ALPN-01 (port 443) issuance is built in.
- Tor hidden-service support is available when Tor is detected.
- I2P eepsite support is controlled by the resolved I2P configuration.
