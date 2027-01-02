# CLI Reference

`redxt-cli` is the required companion client (CLI/TUI) for redxt. It
talks to a running `redxt` server over HTTP.

## Global Flags

Available at every command level, both as `--flag value` and
`--flag=value`:

- `--help` / `-h` — identical output to the bare `help` command
- `--version` / `-v`
- `--debug` — debug output
- `--color` (`auto` by default; `--color=on` can enable ANSI colors on a
  TTY under `TERM=dumb`, but never overrides `NO_COLOR`)
- `--server` — target redxt server URL
- `--token` — API token for authentication
- `--token-file` — read the API token from a file instead
- `--user` — target user or org (`@user`, `+org`)
- `--config` — config profile name (default `cli.yml`)
- `--lang` — language for output
- `--shell` — shell integration: `completions`, `init`, or `help`

## Environment Variables

| Variable | Effect |
|---|---|
| `REDXT_TOKEN` | API token for `redxt-cli`, used when `--token`/`--token-file` are unset |
| `REDXT_AGENT_TOKEN` | Enrollment token supplied by the agent installer; the agent clears it after reading |
| `NO_COLOR` | Any non-empty value disables ANSI colors and emojis for the server, CLI, and agent; no setting overrides it |
| `TERM=dumb` | Disables configured ANSI colors and all emojis; `redxt-cli --color=on` can enable ANSI colors on a TTY |
| `REDXT_OUTPUT_COLOR` | Sets `terminal.color` for the server, CLI, and agent (`auto` or a boolean value) |
| `REDXT_OUTPUT_EMOJI` | Sets `terminal.emoji` for the server, CLI, and agent (boolean value) |

The CLI also reads `terminal.color` and `terminal.emoji` from `cli.yml`; the
server reads them from `server.yml`, and the agent from `agent.yml`. Color
and emoji output require stdout to be a TTY. `--color=off` always disables
ANSI colors. `--color=on` never enables emojis.

Tokens resolve in priority order: `--token` flag > token file >
environment variable > config file.

## Health

```bash
redxt-cli --server http://localhost:64580 health
```

Calls the unauthenticated `GET /server/healthz` endpoint and reports
the server's health state. Running `redxt-cli` with no command starts
the interactive TUI instead. It opens directly into the interface without a
startup banner.

## DNS UPDATE

`redxt-cli dns update` sends RFC 2136 update scripts to an authoritative
server over UDP by default or TCP with `--tcp`. Script input can come from a
file argument or standard input. Supported directives are `server`, `zone`,
`prereq`, `update add`, `update delete`, and `send`.

TSIG authentication reads the shared secret from a file. SIG(0) reads a BIND
public KEY record and its matching private-key file. Keep both credential
files owner-readable only.

```bash
redxt-cli dns update --server dns.example.net --zone example.net \
  --key-name update.example.net. --key-secret-file /secure/update.secret \
  update.txt

redxt-cli dns update --server dns.example.net \
  --sig0-public-key-file /secure/Kupdate.key \
  --sig0-private-key-file /secure/Kupdate.private < update.txt
```

Use `redxt-cli dns update --help` for the complete flag list, including
algorithm and timeout options. A failed or truncated response does not prove
that the server made no change; inspect the zone before retrying.

## Shell Completions

The shell is an optional positional argument; it is auto-detected when
omitted.

```bash
redxt-cli --shell completions bash
redxt-cli --shell completions zsh
redxt-cli --shell init fish
```

## Binary Renaming

`redxt-cli` reads `argv[0]` and reflects the actual invoked name in its
`--help` output, so it can be renamed or symlinked freely.

## redxt-agent

`redxt-agent` runs on remote/managed nodes and shares the same global
flag conventions (`--help`, `--version`, `--debug`, `--color`,
`--lang`, `--shell`, `NO_COLOR`/`TERM=dumb` support). It additionally
accepts `--config`, `--data`, `--log`, `--server`, `--token-file`,
`--mode`, and `--status`. It has no `--token` flag so credentials never
appear in process arguments. `--token-file PATH` reads the first line of a
private file owned by the agent user; `--token-file -` reads one line from
standard input.

```bash
redxt-agent --server http://localhost:64580 --status
```

`--status` requests `/server/healthz` from the configured server, prints the
server's status, version, and mode, and exits `0` for a healthy or
restart-required server state. It exits `1` when the server cannot be reached
or reports another state. This check reports server health, not the local
agent's registration status.

To enroll an agent without putting its token in the process list, pipe the
one-time token into standard input:

```bash
printf '%s\n' "$REDXT_AGENT_TOKEN" | redxt-agent \
  --server https://monitor.example.com --token-file -
```

Successful enrollment saves the token in the private `agent.yml` file for
subsequent service starts.
