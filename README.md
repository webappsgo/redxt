# redxt

[![CI](https://github.com/webappsgo/redxt/actions/workflows/ci.yml/badge.svg)](https://github.com/webappsgo/redxt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/redxt)](https://github.com/webappsgo/redxt/releases)
[![License](https://img.shields.io/github/license/webappsgo/redxt)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/webappsgo/redxt/tree/main/docs)

## About

redxt is a self-hosted DNS, DHCP, PXE, and TFTP platform for home labs through
enterprise networks. It combines authoritative and recursive DNS, dynamic DNS,
address assignment, network boot, HTTP redirects, and clustered operation.
The server-rendered web interface works without JavaScript for core tasks.

On first run, redxt chooses and persists an available high HTTP port, prints
the one-time setup token, and creates a separate operator API credential. Use
the setup token in the setup wizard to create the Primary Admin account.

## Official Site

[redxt.us](https://redxt.us)

## Features

- Authoritative DNS over UDP/TCP, DNS-over-HTTPS, DNS-over-TLS, and
  DNS-over-QUIC
- DNSSEC validation and signed authoritative zones; RFC 2136 updates with
  TSIG, SIG(0), and configured GSS-TSIG identities
- Primary and secondary zone transfers, including AXFR/IXFR and NOTIFY
- Integrated DHCPv4/v6 scopes, reservations, leases, relay, and lease-owned
  DNS updates
- Read-only TFTP and profile-scoped HTTP(S) PXE boot assets for supported
  client architectures, including Windows iPXE chaining
- Host-scoped DDNS updates with DuckDNS, DynDNS2/No-IP, FreeDNS, and ACME-DNS
  compatibility endpoints
- SQLite, libSQL/Turso, and PostgreSQL storage; the AIO image bundles
  PostgreSQL
- Server-rendered public, account, organization, setup, and administration
  pages, with forms that work without JavaScript
- Organization zone and record management, domain verification, and API tokens
- Anonymous, rate-limited browser reporting sinks for CSP, NEL, and frontend errors
- BIND configuration analysis, zone-file imports, and bounded live AXFR
  previews with explicit private-network opt-in
- Backup administration, DNS query diagnostics, and installable PWA support
- Optional Tor hidden service and I2P eepsite hosting
- Authorized maintenance CLI commands for PGP key management and encrypted security-report export
- `redxt-cli` and `redxt-agent`; agents can serve assigned secondary zones and
  relay DHCP for managed network sites
- Cluster identity and enrollment APIs for multi-node operation

## Production

Use the standard Compose deployment for the web interface and DNS, or the
all-in-one network deployment on a Linux Docker host when serving DHCP, TFTP,
and other direct network protocols. The latter uses host networking so DHCP
broadcasts can reach the server. Review the
[installation guide](docs/installation.md) and
[configuration reference](docs/configuration.md) before exposing listeners.

Release binaries are available for Linux, macOS, Windows, and FreeBSD on
amd64 and arm64. For a systemd installation, build with the project Docker
toolchain and install the service with the server binary:

```bash
make build
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/redxt"
sudo "$PROJECT_TMP_DIR/go/bin/redxt" --config /etc/redxt --service --install
sudo systemctl start redxt
```

See the [installation guide](docs/installation.md) for Docker, binary, and
service deployment details.

## Client

`redxt-cli` is the companion command-line client and terminal UI.
`redxt-agent` runs on managed network nodes without a management interface.
Both binaries are included in release artifacts. See the
[CLI reference](docs/cli.md) for commands and configuration.

```bash
redxt-cli --server https://YOUR_SERVER health
```

Replace `YOUR_SERVER` with the server address. The agent reads its credential
from a private token file or standard input; it does not accept tokens in
process arguments.

## Configuration

The server reads `{config_dir}/server.yml` and supported drop-ins under
`{config_dir}/server.d/`; secrets are stored separately in `secrets.yml`.
See the [configuration reference](docs/configuration.md) for settings,
environment variables, database options, and listener configuration.

This project enables a destructive application reset when the recorded
version is below the reset cutoff. It removes application database tables and
cache keys, then clears app-owned config, data, database, cache, log, and backup
contents. Configured database directories outside the application-owned
paths remain in place after the application's tables are dropped. Database
and cache connection settings, `{config_dir}/ssl/`, config and data `tor/` and
`i2p/` directories, and the audit log are kept. Remote database tables
unrelated to this application remain. There is no backup to restore
afterward; reconfigure the application after the reset. See the
[reset details](docs/configuration.md#reconfiguration).

## API

The versioned REST API is rooted at `/api/v1/`. Public health and discovery
routes, DNS endpoints, and the administration API are documented in the
[API reference](docs/api.md). The browser interface and its public pages are
described in the [web app guide](docs/web-app.md).

## Other

The server, CLI, and agent include English, Spanish, Chinese, French, Arabic,
German, Italian, and Japanese. Arabic uses a right-to-left interface. See the
[translation guide](docs/translating.md) to contribute.

Additional guides cover [backup and restore](docs/backup.md),
[administration](docs/admin.md), [security](docs/security.md), and
[integrations](docs/integrations.md).

## Development

Builds and tests run in the project Docker toolchain. Common commands are:

```bash
make test
make build
make docker
```

See the [development guide](docs/development.md) for prerequisites and
verification tiers.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at
your own risk.

- **No Warranty**: The authors are not responsible for damages, data loss, or
  issues arising from use of this software.
- **Not Professional Advice**: This software does not constitute legal,
  financial, medical, or other professional advice.
- **Third-Party Services**: External APIs and services used with this software
  have their own terms of service.
- **Security**: The project follows security practices, but no software is
  guaranteed to be free of vulnerabilities.
- **Production Use**: Evaluate the software for your requirements before
  deploying it in production.

By using this software, you acknowledge that you have read and understood
this disclaimer.

## License

MIT — see [LICENSE.md](LICENSE.md).
