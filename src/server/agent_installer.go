package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/paths"
)

const agentInstallerScript = `#!/bin/sh
set -eu
umask 077

fail() {
    printf '%s\n' "redxt-agent installer: $1" >&2
    exit 1
}

server_url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --server)
            [ "$#" -ge 2 ] || fail "--server requires a URL"
            server_url=$2
            shift 2
            ;;
        *)
            fail "unsupported installer argument"
            ;;
    esac
done
[ -n "$server_url" ] || fail "pass --server https://host"
case "$server_url" in
    https://*) ;;
    *) fail "the server URL must use HTTPS" ;;
esac
case "$server_url" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~:/?#@%+-]* )
        fail "the server URL contains unsupported characters"
        ;;
esac
while [ "${server_url%/}" != "$server_url" ]; do
    server_url=${server_url%/}
done

agent_token=${REDXT_AGENT_TOKEN:-}
[ -n "$agent_token" ] || fail "REDXT_AGENT_TOKEN is required"
case "$agent_token" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]* )
        fail "REDXT_AGENT_TOKEN has an invalid format"
        ;;
esac

case "$(uname -s)" in
    Linux) agent_os=linux ;;
    Darwin) agent_os=darwin ;;
    FreeBSD) agent_os=freebsd ;;
    *) fail "unsupported operating system; install the matching agent binary manually" ;;
esac
case "$(uname -m)" in
    x86_64|amd64) agent_arch=amd64 ;;
    aarch64|arm64) agent_arch=arm64 ;;
    *) fail "unsupported machine architecture" ;;
esac

command -v curl >/dev/null 2>&1 || fail "curl is required"
temp_base=${TMPDIR:-/tmp}
mkdir -p "$temp_base/{project_org}"
temp_dir=$(mktemp -d "$temp_base/{project_org}/{internal_name}-XXXXXX") || fail "could not create a private temporary directory"
install_tmp=
cleanup_agent_install() {
    if [ -f "$temp_dir/agent.tmp" ]; then
        rm -- "$temp_dir/agent.tmp" || return 1
    fi
    if [ -n "$install_tmp" ] && [ -f "$install_tmp" ]; then
        rm -- "$install_tmp" || return 1
    fi
    rmdir "$temp_dir" 2>/dev/null || :
}
trap cleanup_agent_install EXIT
trap 'exit 1' HUP INT TERM

binary_name="{project_name}-agent-$agent_os-$agent_arch"
binary_url="$server_url/api/v1/agent/binaries/$binary_name"
curl -q --proto '=https' --proto-redir '=https' -fLSs --config - --output "$temp_dir/agent.tmp" <<EOF
url = "$binary_url"
header = "Authorization: Bearer $agent_token"
EOF
[ -s "$temp_dir/agent.tmp" ] || fail "the server returned an empty agent binary"

if [ "$(id -u)" -eq 0 ]; then
    install_dir=/usr/local/bin
else
    [ -n "${HOME:-}" ] || fail "HOME is not set for a user installation"
    install_dir=$HOME/.local/bin
fi
mkdir -p "$install_dir" || fail "could not create the agent install directory"
chmod 0755 "$install_dir" || fail "could not set install directory permissions"
install_path=$install_dir/{project_name}-agent
install_tmp=$(mktemp "$install_dir/.{project_name}-agent-XXXXXX") || fail "could not create a private install staging file"
cat "$temp_dir/agent.tmp" >"$install_tmp" || fail "could not stage the agent binary"
chmod 0755 "$install_tmp" || fail "could not set agent binary permissions"
mv -f "$install_tmp" "$install_path" || fail "could not install the agent binary"

REDXT_AGENT_TOKEN=$agent_token "$install_path" --server "$server_url" register || fail "agent registration failed"
unset REDXT_AGENT_TOKEN agent_token
if "$install_path" --service --install; then
    printf '%s\n' "redxt-agent service installed and started"
else
    printf '%s\n' "Service installation failed; starting redxt-agent in the foreground" >&2
    cleanup_agent_install
    trap '' EXIT
    exec "$install_path" --server "$server_url"
fi
`

// NewAgentInstallerHandler serves the one-command POSIX installer described
// by AI.md PART 33. The agent token is supplied through the shell environment.
func NewAgentInstallerHandler() http.Handler {
	script := strings.NewReplacer(
		"{project_name}", paths.ProjectName(),
		"{project_org}", paths.ProjectOrg(),
		"{internal_name}", paths.InternalName(),
	).Replace(agentInstallerScript)
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(script))
	})
}
