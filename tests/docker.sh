#!/usr/bin/env bash
# @@License : MIT
#
# Phase 2 binary validation in Docker Alpine, per AI.md PART 29
# "tests/docker.sh". Builds server + redxt-cli + redxt-agent with
# casjaysdev/go:latest, then exercises the compiled binaries in a
# throwaway alpine:latest container.
set -eo pipefail

PROJECT_NAME=$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n 1)
PROJECT_ORG=$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n 1)
INTERNAL_NAME=$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n 1)
TASK_DIR=
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}}"
BIN_DIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"
BIN_DIR_HOST=$(realpath -m -- "$BIN_DIR")
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
mkdir -p "$PROJECT_TMP_DIR/runs" "$GO_CACHE" "$GO_BUILD" "$BIN_DIR_HOST"
TASK_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/${INTERNAL_NAME}-XXXXXX")
BUILD_TMP="$TASK_DIR/go-tmp"
RUNTIME_DIR="$TASK_DIR/runtime"
mkdir -p "$BUILD_TMP" "$RUNTIME_DIR"
__cleanup_build() {
  rm -r -- "$TASK_DIR"
}
trap __cleanup_build EXIT INT TERM

if [ "${REDXT_SKIP_BUILD:-0}" = "1" ]; then
  for binary in "$BIN_DIR/${PROJECT_NAME}" "$BIN_DIR/${PROJECT_NAME}-cli" "$BIN_DIR/${PROJECT_NAME}-agent"; do
    if [ ! -x "$binary" ]; then
      echo "ERROR: REDXT_SKIP_BUILD=1 requires executable $binary" >&2
      exit 1
    fi
  done
else
  echo "Building host-platform binaries in Docker..."
  # shellcheck disable=SC2016
  timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm \
    --name "${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d '[:space:]')" \
    -v "$PWD:/app" \
    -v "$BIN_DIR_HOST:/build" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
    -v "$GO_BUILD:/usr/local/share/go/cache" \
    -v "$BUILD_TMP:/tmp" \
    -w /app \
    -e TMPDIR=/tmp \
    -e CGO_ENABLED=0 \
    -e GOFLAGS=-buildvcs=false \
    -e PROJECT_NAME="$PROJECT_NAME" \
    casjaysdev/go:latest sh -c '
      set -e
      go build -buildvcs=false -gcflags "all=-N -l" -o "/build/$PROJECT_NAME" ./src
      if [ -d src/client ]; then
        go build -buildvcs=false -gcflags "all=-N -l" -o "/build/$PROJECT_NAME-cli" ./src/client
      fi
      if [ -d src/agent ]; then
        go build -buildvcs=false -gcflags "all=-N -l" -o "/build/$PROJECT_NAME-agent" ./src/agent
      fi'
fi

echo "Testing in Docker (Alpine)..."
# shellcheck disable=SC2140
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm \
  --name "${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d '[:space:]')" \
  -v "$BIN_DIR_HOST:/app" \
  -v "$RUNTIME_DIR:/project-tmp" \
  -e PROJECT_ORG="$PROJECT_ORG" \
  -e INTERNAL_NAME="$INTERNAL_NAME" \
  alpine:latest sh -c "
    set -e

    failures=0
    __fail() {
        echo \"ERROR: \$*\" >&2
        failures=\$((failures + 1))
    }

    apk add --no-cache curl bash file jq >/dev/null

    TEST_DIR=/project-tmp
    if ! id -u "\$INTERNAL_NAME" >/dev/null 2>&1; then
        addgroup -S "\$INTERNAL_NAME"
        adduser -S -D -H -G "\$INTERNAL_NAME" "\$INTERNAL_NAME"
    fi
    chown "\$INTERNAL_NAME:\$INTERNAL_NAME" "\$TEST_DIR"
    SERVER_PID=
    __cleanup() {
        if [ -n \"\$SERVER_PID\" ]; then
            kill "\$SERVER_PID" 2>/dev/null || true
            wait "\$SERVER_PID" 2>/dev/null || true
        fi
    }
    trap __cleanup EXIT

    chmod +x /app/${PROJECT_NAME}
    [ -f /app/${PROJECT_NAME}-cli ] && chmod +x /app/${PROJECT_NAME}-cli
    [ -f /app/${PROJECT_NAME}-agent ] && chmod +x /app/${PROJECT_NAME}-agent

    echo '=== Version Check ==='
    /app/${PROJECT_NAME} --version

    echo '=== Help Check ==='
    /app/${PROJECT_NAME} --help

    echo '=== Binary Info ==='
    ls -lh /app/${PROJECT_NAME}
    file /app/${PROJECT_NAME}

    echo '=== Starting Server for API Tests ==='
    /app/${PROJECT_NAME} --config "\$TEST_DIR/config" --data "\$TEST_DIR/data" --log "\$TEST_DIR/log" --port 64580 > "\$TEST_DIR/server.log" 2>&1 &
    SERVER_PID=\$!
    ATTEMPT=0
    HEALTH_CODE=
    while [ \"\$ATTEMPT\" -lt 60 ]; do
        HEALTH_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: application/json' http://localhost:64580/server/healthz 2>/dev/null || true)
        if [ \"\$HEALTH_CODE\" = '200' ]; then
            break
        fi
        if ! kill -0 \"\$SERVER_PID\" 2>/dev/null; then
            break
        fi
        ATTEMPT=\$((ATTEMPT + 1))
        sleep 1
    done
    if [ \"\$HEALTH_CODE\" != '200' ]; then
        __fail \"server did not become healthy (HTTP \$HEALTH_CODE after \$ATTEMPT seconds)\"
        sed -E 's/(setup token: )[[:xdigit:]]+/\1xxxxx/I; s/((token|password|secret)[=: ]+)[^ ,]+/\1xxxxx/I' \"\$TEST_DIR/server.log\" >&2
        exit 1
    fi
    echo '=== Health Endpoint Tests ==='
    if ! curl -q -LSsf http://localhost:64580/server/healthz >/dev/null; then __fail '/server/healthz'; fi
    if ! curl -q -LSsf -H 'Accept: application/json' http://localhost:64580/server/healthz | jq . >/dev/null; then __fail '/server/healthz JSON'; fi
    if ! curl -q -LSsf -H 'Accept: text/plain' http://localhost:64580/server/healthz >/dev/null; then __fail '/server/healthz text/plain'; fi
    API_HEALTH=\$(curl -q -LSsf -H 'Accept: application/json' http://localhost:64580/api/v1/server/healthz)
    if ! printf '%s' "\$API_HEALTH" | jq . >/dev/null; then
        __fail '/api/v1/server/healthz did not return JSON'
        printf '%s\n' "\$API_HEALTH" >&2
    fi

    echo '=== Admin Auth Tests ==='
    HTTP_CODE=\$(curl -q -Ss -o /dev/null -w '%{http_code}' http://localhost:64580/server/administration/info)
    if [ \"\$HTTP_CODE\" = '302' ] || [ \"\$HTTP_CODE\" = '303' ] || [ \"\$HTTP_CODE\" = '401' ]; then
        echo '✓ Admin route reachable/gated'
    else
        __fail \"unexpected admin route status \$HTTP_CODE\"
    fi

    if grep -Ei -- 'setup token: [a-f0-9]{32}' "\$TEST_DIR/server.log" >/dev/null; then
        __fail 'setup token was disclosed to noninteractive output'
    fi
    echo '✓ Setup token stayed undisclosed to noninteractive output'

    echo '=== Binary Rename Tests ==='
    cp /app/${PROJECT_NAME} /app/renamed-server
    chmod +x /app/renamed-server
    if SERVER_HELP=\$(/app/renamed-server --help 2>&1); then
      if printf '%s\n' \"\$SERVER_HELP\" | grep -- 'renamed-server' >/dev/null; then
        echo '✓ Server binary rename works (--help shows actual name)'
      else
        __fail 'Server --help does not show renamed binary name'
      fi
    else
        __fail 'renamed server --help failed'
    fi

    echo '=== Client Tests (if exists) ==='
    if [ -f /app/${PROJECT_NAME}-cli ]; then
        if ! /app/${PROJECT_NAME}-cli --version; then __fail 'CLI --version failed'; fi
        if ! /app/${PROJECT_NAME}-cli --help; then __fail 'CLI --help failed'; fi

        cp /app/${PROJECT_NAME}-cli /app/renamed-cli
        chmod +x /app/renamed-cli
        if CLI_HELP=\$(/app/renamed-cli --help 2>&1); then
          if printf '%s\n' \"\$CLI_HELP\" | grep -- 'renamed-cli' >/dev/null; then
            echo '✓ CLI binary rename works'
          else
            __fail 'CLI --help does not show renamed binary name'
          fi
        else
            __fail 'renamed CLI --help failed'
        fi

        if CLI_HEALTH=\$(/app/${PROJECT_NAME}-cli --server http://localhost:64580 health); then
            CLI_HEALTH_EXIT=0
        else
            CLI_HEALTH_EXIT=\$?
        fi
        CLI_HEALTH_STATUS=\$(printf '%s\n' \"\$CLI_HEALTH\" | sed -n 's/^Status:[[:space:]]*//p' | tr '[:upper:]' '[:lower:]')
        case \"\$CLI_HEALTH_STATUS:\$CLI_HEALTH_EXIT\" in
            healthy:0|degraded:1|unhealthy:1|restart_required:1|maintenance:1|shutting_down:1)
                echo \"✓ CLI health command reported \$CLI_HEALTH_STATUS with exit \$CLI_HEALTH_EXIT\"
                ;;
            *)
                __fail \"CLI health status \$CLI_HEALTH_STATUS disagrees with exit \$CLI_HEALTH_EXIT\"
                printf '%s\n' \"\$CLI_HEALTH\" >&2
                ;;
        esac
    else
        echo 'SKIP: client not built' >&2
    fi

    echo '=== Agent Tests (if exists) ==='
    if [ -f /app/${PROJECT_NAME}-agent ]; then
        if ! /app/${PROJECT_NAME}-agent --version; then __fail 'agent --version failed'; fi
        if ! /app/${PROJECT_NAME}-agent --help; then __fail 'agent --help failed'; fi

        cp /app/${PROJECT_NAME}-agent /app/renamed-agent
        chmod +x /app/renamed-agent
        if AGENT_HELP=\$(/app/renamed-agent --help 2>&1); then
          if printf '%s\n' \"\$AGENT_HELP\" | grep -- 'renamed-agent' >/dev/null; then
            echo '✓ Agent binary rename works'
          else
            __fail 'Agent --help does not show renamed binary name'
          fi
        else
            __fail 'renamed agent --help failed'
        fi
    else
        echo 'SKIP: agent not built' >&2
    fi

    echo '=== Stopping Server ==='
    kill \$SERVER_PID
    wait \$SERVER_PID 2>/dev/null || true

    if [ \"\$failures\" -gt 0 ]; then
        echo \"ERROR: \$failures test(s) failed\" >&2
        exit 1
    fi
    echo '=== All tests passed ==='
"

echo "Docker tests completed successfully"
