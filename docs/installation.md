# Installation

## Docker (Recommended)

Compose files live in `docker/`, but Compose must run from an isolated
deployment directory so its relative `volumes/` paths never create runtime
data in the source checkout. Choose a durable deployment directory outside
the repository for production:

```bash
PROJECT_ROOT="$(git rev-parse --show-toplevel)"
# Replace this with a durable path outside the source checkout.
DEPLOY_DIR="/path/to/redxt-deployment"
mkdir -p "$DEPLOY_DIR/volumes/config" "$DEPLOY_DIR/volumes/data"
cp "$PROJECT_ROOT/docker/docker-compose.yml" "$DEPLOY_DIR/docker-compose.yml"
cd "$DEPLOY_DIR" && docker compose up -d
```

The development Compose file uses DNS port `5353` so it can coexist with
a production resolver. Copy `docker/docker-compose.dev.yml` to a separate
isolated runtime directory before running it. `docker/docker-compose.test.yml`
is reserved for automated tests. See AI.md PART 27 for the temporary-directory
workflow used for local/test deployments. For a throwaway development run,
copy the Compose file into a temporary directory under
`${TMPDIR:-$HOME/.local/tmp}/webappsgo/redxt-XXXXXX`, create its
`volumes/config` and `volumes/data` directories there, and run Compose from
that directory. Stop
the stack and remove only that generated temporary directory when finished.

The standard Compose file publishes the web listener and DNS UDP/TCP. The
bridge-mode all-in-one Compose file publishes only the web listener. For a
Linux Docker host that will serve DHCP, TFTP, or DNS directly on its network
interfaces, use `docker/all-in-one-network.yml`; it uses host networking so
DHCP broadcasts can reach the server and protocol listeners use their standard
ports. Configure the host firewall and service-specific listener settings
before enabling network clients. The web listener uses port `64580` in this
variant. The host must have those ports available, including DNS `53/tcp` and
`53/udp`, HTTPS `443/tcp`, DoT `853/tcp`, DoQ `853/udp`, TFTP `69/udp`, DHCPv4
`67/udp`, and DHCPv6 `547/udp`. On Docker hosts without Linux host networking,
use a DHCP relay or a bare-host installation for broadcast DHCP. Do not expose
a listener through a firewall or container mapping unless its matching
service is enabled and configured.

## Binary

Check the project's [GitHub releases](https://github.com/webappsgo/redxt/releases)
for available binary channels and artifacts. Release builds target all 8
platforms (linux/darwin/windows/freebsd × amd64/arm64). A source build uses
the Docker Go toolchain and places binaries in the project-scoped temporary
directory, not in the checkout:

```bash
make build
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/redxt"
"$PROJECT_TMP_DIR/go/bin/redxt" --config /etc/redxt
```

The server binary is self-contained and does not require a Go installation
on the deployment host.

## Systemd Service

Running as a dedicated system user avoids permanent root. Escalation is
required only once, to install the service and bind privileged ports:

```bash
make build
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/redxt"
sudo "$PROJECT_TMP_DIR/go/bin/redxt" --config /etc/redxt --service --install
sudo systemctl start redxt
sudo systemctl status redxt
```

`--service --uninstall` and `--service --disable` reverse the install.
In `$USER` mode (no escalation), redxt binds only ports above 1024.

## Configuration

See [Configuration](configuration.md) for `server.yml`, environment
variables, and first-run behavior.
