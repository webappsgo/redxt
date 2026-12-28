# Integrations

## Identity and account security

Server Admins and Regular Users authenticate as separate account types. Local
passwords use Argon2id. Accounts can enroll TOTP and WebAuthn passkeys, with
recovery keys for second-factor recovery. The browser sign-in page supports
configured OIDC providers for both account types. OIDC login starts at
`GET /server/auth/oidc/{provider}` and returns through the provider-specific
callback at `/server/auth/oidc/{provider}/callback`; configured RP-initiated
logout is also supported. Native clients can use the OIDC API flow and exchange
its one-time callback code for a bearer token. Regular User and Server Admin
accounts remain separate records.

Server Admins manage OIDC, LDAP, and SAML provider settings through the admin
API and no-JavaScript admin pages. SAML login starts at
`GET /server/auth/saml/{provider}` and posts the IdP response to
`POST /server/auth/saml/{provider}/acs`; SP metadata is public at
`GET /server/auth/saml/{provider}/metadata`. The native API flow starts at
`GET /api/{api_version}/server/auth/saml/{provider}` and exchanges the
browser-completed login at
`POST /api/{api_version}/server/auth/saml/{provider}/exchange`. SAML
assertions are verified against IdP metadata and replay checked before
account mapping. LDAP sign-in is available at `GET/POST
/server/auth/ldap/{provider}`. The provider chooser is at
`GET /server/auth/ldap`. Native clients list providers at
`GET /api/{api_version}/server/auth/ldap`, authenticate at
`POST /api/{api_version}/server/auth/ldap/{provider}`, and finish first-login
username confirmation through `/server/auth/external/username` followed by
`POST /api/{api_version}/server/auth/ldap/{provider}/exchange`. SAML single
logout is available for configured providers.
LDAP referrals remain disabled unless explicitly enabled; enabled referrals
use the provider's configured TLS mode and service-account bind policy. Group
searches use RFC 2696 paging, nested membership can be enabled per provider,
and repeated failed user binds are throttled per identity. Administrators can
run a credentialed live bind and group lookup from the LDAP provider page or
`POST /api/{api_version}/server/{admin_path}/security/auth/ldap/providers/{provider}/test`;
the check does not create a session and reports the configured TLS mode, bind
and user-lookup results, and at most 20 resolved groups.
The served OpenAPI document includes external sign-in operations only while
their provider family has an enabled provider.
SAML provider administration can generate a self-signed SP pair or import
matching PEM certificate/key files; the private key is stored encrypted when
generated and as a private file when imported. Provider secrets are stored as
credentials and are omitted from admin API responses.

## DNS protocols and clients

- Authoritative primary and secondary zones are served over DNS UDP/TCP.
- DNS-over-HTTPS implements RFC 8484 at `/dns-query` on HTTPS. DNS-over-TLS
  and DNS-over-QUIC use separate listeners when a usable certificate is
  configured.
- DNSSEC validation and authoritative signing are available for configured
  zones. Operators can manage signing keys and inspect DS material in the
  organization zone pages and API.
- RFC 2136 DNS UPDATE is supported over DNS transports. Updates can be
  authenticated with TSIG or registered SIG(0) public keys; GSS-TSIG is also
  available when Kerberos is configured. `redxt-cli dns update` accepts
  update scripts and signs requests with TSIG or SIG(0). See the
  [CLI reference](cli.md#dns-update) and the [API reference](api.md#dns-management-and-dynamic-updates).
- Primary and secondary zone transfers use AXFR/IXFR and authenticated
  transfer keys. NOTIFY is supported for configured secondary masters.
- Conditional forwarding routes matching subnet, domain, TLD, or regular
  expression policies to configured upstream pairs. Client groups can select
  their own upstream pair. This is policy-scoped forwarding, not an open
  recursive resolver for arbitrary third-party names.

DNSCrypt and encrypted upstream transports are not currently available.
Transport settings are documented in the
[configuration reference](configuration.md).

### Dynamic DNS

Organization and personal DDNS hosts can be updated with a host-scoped
credential. The native JSON endpoint is `POST /api/{api_version}/ddns/update`.
The `ddns` host also provides DuckDNS-compatible `GET /update`, DynDNS2/No-IP
compatible `GET /nic/update`, FreeDNS-compatible `GET /update.php`, and
ACME-DNS-compatible `POST /register` and `POST /update` endpoints. Each
credential is restricted to its assigned host; update history is retained
without exposing the raw credential. See
[DDNS management](api.md#dns-management-and-dynamic-updates) for request formats.

## DHCP and network boot

The server manages organization-scoped DHCPv4/v6 scopes, reservations, and
leases. Scope policy can relay through an enrolled `redxt-agent` when the
server is not on the client network. Relay assignments are tied to an
interface, site, and scope; agents report non-loopback interface addresses
and public-address diagnostics to help administrators distinguish overlapping
private networks. Public-address comparison is diagnostic and does not grant
DHCP scope access.

Scopes can optionally update DNS when leases are created, renewed, released,
or expire. The configured policy uses RFC 2136 prerequisites and DHCID
ownership so a lease cannot replace manually managed or another client's
records. PXE profiles select boot assets by client architecture and firmware.
The server supplies DHCP boot options only when the profile and an explicit
server address match.

TFTP serves published boot assets read-only over UDP. Its default access
policy allows private address ranges; Server Admins can choose that policy,
allow all sources, or configure CIDRs. Assets are added by an authenticated
Server Admin upload or safe HTTP(S) import, not by TFTP write requests. Large
images may be delivered over HTTP(S) through the profile-scoped
`/pxeboot/{profile_id}/...` routes. On an optional `pxe` host, `/` shows setup
instructions and `/pxeboot` plus `/pxeboot/*` are in-process aliases, not
redirects. Windows profiles can chain iPXE to a separately published ISO.
For Docker deployments, use `docker/all-in-one-network.yml` on Linux when
serving DHCP broadcasts or direct DNS/TFTP traffic; the bridge-mode AIO file
publishes only the web listener. See the
[installation guide](installation.md#docker-recommended), the [admin guide](admin.md#dhcp-and-pxe), and
[API reference](api.md#dhcp-and-pxe).

## Client, agent, and cluster connections

`GET /api/autodiscover` and `GET /api/{api_version}/` return the same public
discovery document. It describes the API version, public origins, and
operator-provisioned CLI and agent binaries. Onion and I2P addresses appear
only when their exposure settings are enabled. Discovery does not publish
configuration values or credentials.

`redxt-agent` has no web UI or general management API. It can serve assigned
secondary zones over DNS UDP/TCP and optional DoT/DoQ listeners, accept signed
zone and DHCP relay assignments from the server, and report interface and
public-address diagnostics. The server UI and scoped REST APIs manage admin,
organization, and personal agents. Agent credentials are limited to that
agent's enrollment, heartbeat, reports, signed-policy polling, and verified
binary download. See the [CLI reference](cli.md#redxt-agent) and
[admin guide](admin.md#available-pages).

Server-to-server clustering has initial identity, key, and join-token APIs.
Automated join bootstrap, shared configuration and secrets, and complete
failover/election behavior are still in progress; the join endpoints do not
by themselves make a deployment highly available. Review the
[cluster administration notes](admin.md#cluster-nodes) before configuring
multiple server instances.

The server provides a Streamable HTTP MCP endpoint at
`/api/{api_version}/server/mcp`, with `/api/mcp` and `/mcp` aliases. It uses
Bearer-token authentication and filters tools by token scope. The public
guide at `/server/help/mcp` describes the active endpoint and available
tools.

## Security reporting and well-known resources

- `/.well-known/security.txt` publishes the configured RFC 9116 reporting
  contact and expiry. `/.well-known/pgp-key.asc` is available when a project
  key is configured.
- `/.well-known/llms.txt` and `/llms.txt` provide public machine-readable
  documentation discovery.
- `/api/autodiscover` is the public client and binary discovery endpoint.

The [security guide](security.md) documents the security-report lifecycle,
key handling, and public status page.

## Other integrations

- Tor hidden-service support activates when Tor is detected. Address
  publication is controlled by the Tor exposure setting.
- I2P hosts one server-side eepsite when `server.i2p.enabled` is true. The
  default is off on bare metal and in VMs and on in an application container.
  An available i2pd binary is preferred and is run as a dedicated app-managed
  process; otherwise, a configured `server.i2p.sam_address` selects an
  external SAM bridge. The app owns the destination key and forwards streams
  to a separate loopback HTTP listener. It does not run an I2P relay, exit,
  SOCKS proxy, or HTTP proxy. Address publication is separately opt-in through
  `server.i2p.expose`.
- Webhook notification channels can be configured with the notification
  system. Outbound webhook payloads contain summaries and use a stable UUIDv7
  `X-Webhook-ID` across delivery attempts so receivers can deduplicate them.
  Policy-hit events are sent only for HTTP requests rejected by a configured
  server policy. DNS queries never trigger these events, and the summary does
  not include client addresses, request URLs or DNS query names.
  Network failures, `408`, `429`, and all `5xx` responses retry on the
  1-minute, 5-minute, 15-minute, 1-hour, 6-hour, and 24-hour schedule before
  being dropped; a longer `Retry-After` delays the next attempt. Other `3xx`
  and `4xx` responses are permanent failures and are logged as
  `notify.webhook_failed`. A Terraform provider is not currently distributed.
- Generic federation and external identity-provider sign-in are not
  currently enabled.

Neither Tor nor I2P enables relay, exit, or proxy traffic through redxt.
