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
  -e TOR_WAIT="${TOR_WAIT:-300}" \
  -e I2P_WAIT="${I2P_WAIT:-600}" \
  -e REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
  alpine:latest sh -c "
    set -e

    failures=0
    __fail() {
        echo \"ERROR: \$*\" >&2
        failures=\$((failures + 1))
    }
    __health_contract() {
        printf '%s' \"\$1\" | jq -e '
          (.status == \"healthy\" or .status == \"degraded\" or .status == \"restart_required\") and
          .checks.database == \"ok\" and .checks.scheduler == \"ok\" and
          (.status != \"healthy\" or ([.checks[] | select(. != \"ok\")] | length == 0)) and
          (.status != \"restart_required\" or .pending_restart == true) and
          (.status != \"degraded\" or ((.degraded_reasons // [] | length > 0) or ([.checks[] | select(. == \"degraded\" or . == \"error\")] | length > 0))) and
          ((.features.tor.enabled == false and .features.tor.status == \"disabled\" and .features.tor.running == false and .features.tor.hostname == \"\") or
            (.features.tor.enabled == true and .features.tor.status == \"healthy\" and .features.tor.running == true and .checks.tor == \"ok\") or
            (.features.tor.enabled == true and .features.tor.status == \"starting\" and .features.tor.running == false and .checks.tor == \"ok\") or
            (.features.tor.enabled == true and .features.tor.status == \"unavailable\" and .features.tor.running == false and .checks.tor == \"degraded\")) and
          ((.features.i2p.enabled == false and .features.i2p.status == \"disabled\" and .features.i2p.running == false and .features.i2p.hostname == \"\") or
            (.features.i2p.enabled == true and .features.i2p.status == \"healthy\" and .features.i2p.running == true and .checks.i2p == \"ok\") or
            (.features.i2p.enabled == true and .features.i2p.status == \"starting\" and .features.i2p.running == false and .checks.i2p == \"ok\") or
            (.features.i2p.enabled == true and .features.i2p.status == \"unavailable\" and .features.i2p.running == false and .checks.i2p == \"degraded\"))
        ' >/dev/null
    }

    apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates util-linux-misc >/dev/null

    TEST_DIR=/project-tmp
    mkdir -p \"\$TEST_DIR/config\"
    cat > \"\$TEST_DIR/config/server.yml\" <<'SERVER_CONFIG_EOF'
tor:
  enabled: true
  publish_address: true
i2p:
  publish_address: true
SERVER_CONFIG_EOF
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
    HEALTH_STATUS=
    HEALTH_JSON=
    while [ \"\$ATTEMPT\" -lt 60 ]; do
        HEALTH_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: application/json' http://localhost:64580/server/healthz 2>/dev/null || true)
        if [ \"\$HEALTH_CODE\" = '200' ]; then
            HEALTH_JSON=\$(curl -q -LSsf --max-time 10 -H 'Accept: application/json' http://localhost:64580/server/healthz 2>/dev/null || true)
            HEALTH_STATUS=\$(printf '%s' \"\$HEALTH_JSON\" | jq -r '.status // empty' 2>/dev/null || true)
        fi
        if [ \"\$HEALTH_CODE\" = '200' ] && __health_contract \"\$HEALTH_JSON\"; then
            break
        fi
        if ! kill -0 \"\$SERVER_PID\" 2>/dev/null; then
            break
        fi
        ATTEMPT=\$((ATTEMPT + 1))
        sleep 1
    done
    if [ \"\$HEALTH_CODE\" != '200' ] || ! __health_contract \"\$HEALTH_JSON\"; then
        __fail \"server did not report a valid health state (HTTP \$HEALTH_CODE, status \$HEALTH_STATUS, after \$ATTEMPT seconds)\"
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

    echo '=== First-Run Setup API Tests ==='
    SETUP_TOKEN=\$(script -qefc \"/app/${PROJECT_NAME} --config \$TEST_DIR/config --data \$TEST_DIR/data --log \$TEST_DIR/log --maintenance setup-token\" /dev/null | sed -n 's/^Setup token (shown once): //p' | tr -d '\r')
    if [ -z \"\$SETUP_TOKEN\" ]; then
        __fail 'root-only setup-token TTY command did not disclose a setup token'
    else
        if ! printf '%s' \"\$SETUP_TOKEN\" | grep -Eq '^[a-f0-9]{32}$'; then __fail 'setup-token TTY output did not parse as a 32-character token'; fi
        SETUP_HASH=\$(printf '%s' \"\$SETUP_TOKEN\" | sha256sum | cut -d ' ' -f 1)
        if [ ! -f \"\$TEST_DIR/config/setup_token.txt\" ] || [ \"\$SETUP_HASH\" != \"\$(cat \"\$TEST_DIR/config/setup_token.txt\")\" ]; then __fail 'setup-token command and running server do not share the same setup-token file'; fi
        if ! su -s /bin/sh \"\$INTERNAL_NAME\" -c \"test -r \$TEST_DIR/config/setup_token.txt\"; then __fail 'runtime account cannot read the root-rotated setup-token file'; fi
        API_BASE=http://localhost:64580/api/v1/server/administration
        AUTH_HEADER=\"Authorization: Bearer \$SETUP_TOKEN\"
        VERIFY_BODY=\$(curl -q -LSs -w '\\n%{http_code}' -X POST -H 'Accept: application/json' -H \"\$AUTH_HEADER\" \"\$API_BASE/setup/verify\")
        HTTP_CODE=\${VERIFY_BODY##*$'\\n'}
        if [ \"\$HTTP_CODE\" != '200' ]; then
            __fail \"setup token verification returned HTTP \$HTTP_CODE: \${VERIFY_BODY%$'\\n'*}\"
        fi
        HTTP_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -X POST -H 'Accept: application/json' -H \"\$AUTH_HEADER\" -H 'Content-Type: application/json' -d '{\"username\":\"testadmin\",\"email\":\"admin@example.test\",\"password\":\"Correct Horse 123!\"}' \"\$API_BASE/setup/account\")
        if [ \"\$HTTP_CODE\" != '201' ]; then
            __fail \"setup account step returned HTTP \$HTTP_CODE\"
        fi
        SETUP_RESPONSE=\$(curl -q -LSsf -X POST -H 'Accept: application/json' -H \"\$AUTH_HEADER\" \"\$API_BASE/setup/token\")
        ADMIN_TOKEN=\$(printf '%s' "\$SETUP_RESPONSE" | jq -er '.data.token')
        if [ -z \"\$ADMIN_TOKEN\" ]; then
            __fail 'setup token step did not return the one-time API token'
        else
            for setup_step in \
                'config|{\"application_name\":\"redxt test\",\"public_origin\":\"\",\"mode\":\"development\"}' \
                'security|{\"backup_password\":\"\",\"two_factor\":false}' \
                'services|{\"https_enabled\":false,\"enable_multi_user\":false}'; do
                STEP=\${setup_step%%|*}
                BODY=\${setup_step#*|}
                HTTP_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -X POST -H 'Accept: application/json' -H \"\$AUTH_HEADER\" -H 'Content-Type: application/json' -d \"\$BODY\" \"\$API_BASE/setup/\$STEP\")
                if [ \"\$HTTP_CODE\" != '200' ]; then __fail \"setup \$STEP step returned HTTP \$HTTP_CODE\"; fi
            done
            HTTP_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -X POST -H 'Accept: application/json' -H \"\$AUTH_HEADER\" \"\$API_BASE/setup/complete\")
            if [ \"\$HTTP_CODE\" != '200' ]; then __fail \"setup completion returned HTTP \$HTTP_CODE\"; fi
            HTTP_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: application/json' -H \"Authorization: Bearer \$ADMIN_TOKEN\" \"\$API_BASE/updates\")
            if [ \"\$HTTP_CODE\" != '200' ]; then __fail \"generated operator token returned HTTP \$HTTP_CODE on /updates\"; fi
            HTTP_CODE=\$(curl -q -LSs -o /dev/null -w '%{http_code}' -H 'Accept: application/json' \"\$API_BASE/updates\")
            if [ \"\$HTTP_CODE\" != '401' ]; then __fail \"unauthenticated operator route returned HTTP \$HTTP_CODE\"; fi
        fi
        unset SETUP_TOKEN SETUP_HASH AUTH_HEADER ADMIN_TOKEN SETUP_RESPONSE VERIFY_BODY
    fi

    overlay() {
        curl -q -LSsf --max-time 10 -H 'Accept: application/json' http://localhost:64580/api/v1/server/healthz | jq -r \".features.\$1.\$2\"
    }
    health_check() {
        curl -q -LSsf --max-time 10 -H 'Accept: application/json' http://localhost:64580/api/v1/server/healthz | jq -r \".checks.\$1 // empty\"
    }
    echo '=== Tor hidden service ==='
    if ! command -v tor >/dev/null 2>&1; then __fail 'tor binary is not installed in the application container'; fi
    if [ \"\$(overlay tor enabled)\" != 'true' ]; then __fail 'features.tor.enabled is not true'; fi
    case \"\$(overlay tor status)\" in
        disabled|starting|healthy|unavailable) echo '✓ Tor health status is valid' ;;
        *) __fail 'features.tor.status is not a contract word' ;;
    esac
    for _ in \$(seq 1 \"\$TOR_WAIT\"); do [ \"\$(overlay tor status)\" = 'healthy' ] && break; sleep 1; done
    if [ \"\$(overlay tor status)\" = 'healthy' ]; then
        if ! printf '%s' \"\$(overlay tor hostname)\" | grep -Eq '^[a-z2-7]{56}\\.onion$'; then __fail 'Tor hostname is not a v3 onion address'; fi
        if [ \"\$(overlay tor running)\" != 'true' ]; then __fail 'features.tor.running is not true'; fi
        if [ \"\$(health_check tor)\" != 'ok' ]; then __fail 'checks.tor is not ok'; fi
        if [ ! -s \"\$TEST_DIR/data/tor/site/hostname\" ]; then __fail 'Tor hostname file was not persisted'; fi
        for path in \"\$TEST_DIR/config/tor\" \"\$TEST_DIR/data/tor\" \"\$TEST_DIR/data/tor/site\"; do
            if [ \"\$(stat -c %a \"\$path\")\" != '700' ]; then __fail \"Tor directory mode is not 700: \$path\"; fi
        done
    elif [ \"\$REQUIRE_OVERLAY\" = '1' ]; then
        __fail \"Tor did not become healthy within \$TOR_WAIT seconds\"
    else
        echo \"SKIP: Tor did not bootstrap within \$TOR_WAIT seconds (no outbound network?)\" >&2
        case \"\$(overlay tor status)\" in
            starting) if [ \"\$(health_check tor)\" != 'ok' ]; then __fail 'starting Tor does not map to checks.tor ok'; fi ;;
            unavailable) if [ \"\$(health_check tor)\" != 'degraded' ]; then __fail 'unavailable Tor does not map to checks.tor degraded'; fi ;;
            *) __fail 'Tor status is neither starting nor unavailable while not healthy' ;;
        esac
    fi

    echo '=== I2P eepsite ==='
    if ! command -v i2pd >/dev/null 2>&1; then __fail 'i2pd binary is not installed in the application container'; fi
    if [ \"\$(overlay i2p enabled)\" != 'true' ]; then __fail 'features.i2p.enabled is not true in an application container'; fi
    if [ \"\$(overlay i2p provider)\" != 'i2pd' ]; then __fail 'features.i2p.provider is not i2pd'; fi
    case \"\$(overlay i2p status)\" in
        starting|healthy|unavailable) echo '✓ I2P health status is valid' ;;
        *) __fail 'features.i2p.status is not a contract word for enabled I2P' ;;
    esac
    for _ in \$(seq 1 \"\$I2P_WAIT\"); do [ \"\$(overlay i2p status)\" = 'healthy' ] && break; sleep 1; done
    if [ \"\$(overlay i2p status)\" = 'healthy' ]; then
        if ! printf '%s' \"\$(overlay i2p hostname)\" | grep -Eq '^[a-z2-7]{52}\\.b32\\.i2p$'; then __fail 'I2P hostname is not a .b32.i2p address'; fi
        if [ \"\$(overlay i2p running)\" != 'true' ]; then __fail 'features.i2p.running is not true'; fi
        if [ \"\$(health_check i2p)\" != 'ok' ]; then __fail 'checks.i2p is not ok'; fi
        if ! find \"\$TEST_DIR/data/i2p/site\" -type f -size +0 | grep . >/dev/null; then __fail 'I2P destination key was not persisted'; fi
    elif [ \"\$REQUIRE_OVERLAY\" = '1' ]; then
        __fail \"I2P did not become healthy within \$I2P_WAIT seconds\"
    else
        echo \"SKIP: I2P did not bootstrap within \$I2P_WAIT seconds (no outbound network?)\" >&2
        case \"\$(overlay i2p status)\" in
            starting|unavailable) ;;
            *) __fail 'I2P status is neither starting nor unavailable while not healthy' ;;
        esac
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
