# redxt

**redxt** is a self-hosted DNS, DHCP, PXE, and TFTP platform for home labs
through enterprise networks. It combines authoritative and recursive DNS,
dynamic DNS, DHCPv4/v6, network boot, HTTP redirects, and clustered operation.
The server also provides setup, administration, regular-user accounts,
organizations, DNS zones and records, custom-domain verification, and API
tokens. The repository ships the companion `redxt-cli` and `redxt-agent`
binaries; their available commands and configuration are documented in the
[CLI reference](cli.md).

## Quick Start

Start with the [installation guide](installation.md), which covers Compose,
release binaries, and systemd. The all-in-one network Compose configuration
requires Linux host networking to receive DHCP broadcasts and serve direct
DNS, TFTP, and DHCP traffic. Keep runtime volumes outside the source checkout.

On first run redxt selects a random port in the 64000-64999 range
(persisted to `server.yml`), prints a one-time setup token to an interactive
operator terminal and stores only its hash in the owner-only
`{config_dir}/setup_token.txt` file (owned by the service account in
privileged service mode). It creates the operator API credential in
`secrets.yml` and prints it once, then serves the setup wizard until the
Primary Admin account is created. These are separate credentials: the setup
token completes the wizard, while the operator token is the built-in `adm_`
API credential.

## Current Features

- Authoritative DNS over UDP and TCP
- RFC 8484 DNS-over-HTTPS at `/dns-query` on HTTPS
- DNS-over-TLS and DNS-over-QUIC on configured listeners when a certificate
  is available
- DNSSEC validation and signed zones, RFC 2136 updates, and primary/secondary
  transfers
- Conditional DNS forwarding with policy and client-group routing
- Organization-managed DHCPv4/v6 scopes, reservations, leases, and DNS updates
- Read-only TFTP and profile-scoped HTTP(S) PXE delivery, including Windows
  iPXE chaining
- Host-scoped dynamic DNS with common provider-compatible update endpoints
- Server-rendered public, account, organization, setup, and administration
  pages, with forms that work without JavaScript
- Public landing page at `/` with configured project content
- Organization zone and DNS record management, including domain verification
- Custom-domain verification, API token management, and backup administration
- Installable PWA with offline handling for eligible public pages
- Companion `redxt-cli` and `redxt-agent` binaries; agents can serve assigned
  secondary zones and relay DHCP for managed sites
- Cluster identity and enrollment APIs; automated join bootstrap and full
  multi-node failover remain in progress

See the guides below for the current browser, administration, configuration,
and API behavior.

## Documentation

- [Installation](installation.md)
- [Configuration](configuration.md)
- [API Reference](api.md)
- [CLI Reference](cli.md)
- [Backup and Restore](backup.md)
- [Admin Panel](admin.md)
- [Web app and offline behavior](web-app.md)
- [Security](security.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translating](translating.md)

## Links

- Source: <https://github.com/webappsgo/redxt>
- Reference deployment: `redxt.us`

## License

MIT
