#!/usr/bin/env bash
# @@License : WTFPL
#
# Browser E2E suite from AI.md PART 29. It runs the tagged chromedp tests
# in the Go toolchain container and keeps caches and failure artifacts
# under the project's shared temporary root.
set -Eeuo pipefail

PROJECT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$PROJECT_DIR"

PROJECT_NAME=$(awk '$1 == "project_name:" { print $2; exit }' IDEA.md)
PROJECT_ORG=$(awk '$1 == "project_org:" { print $2; exit }' IDEA.md)
INTERNAL_NAME=$(awk '$1 == "internal_name:" { print $2; exit }' IDEA.md)
if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf 'Project identity is incomplete in IDEA.md\n' >&2
  exit 1
fi

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
E2E_PROJECT_TMP_DIR="${E2E_PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
E2E_GO_CACHE="${E2E_GO_CACHE:-$E2E_PROJECT_TMP_DIR/go/mod}"
E2E_GO_BUILD="${E2E_GO_BUILD:-$E2E_PROJECT_TMP_DIR/go/build}"
E2E_DOCKER_MEM="${E2E_DOCKER_MEM:-4g}"
E2E_DOCKER_CPUS="${E2E_DOCKER_CPUS:-2}"
E2E_DOCKER_CPU_SHARES="${E2E_DOCKER_CPU_SHARES:-256}"
E2E_DOCKER_TIMEOUT="${E2E_DOCKER_TIMEOUT:-3600}"

mkdir -p "$E2E_GO_CACHE" "$E2E_GO_BUILD" "$E2E_PROJECT_TMP_DIR/runs"
RUN_DIR=$(mktemp -d "$E2E_PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")
LOG="$RUN_DIR/e2e.log"

__cleanup() {
  local status=$?
  trap - EXIT
  if [[ $status -eq 0 ]]; then
    rm -r -- "$RUN_DIR"
  else
    printf 'E2E failed; diagnostics are in %s\n' "$RUN_DIR" >&2
  fi
  exit "$status"
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

CONTAINER_NAME="$PROJECT_NAME-$(od -An -N4 -tx1 /dev/urandom | tr -d '[:space:]')"
printf 'Running browser E2E suite in Docker (%s)\n' "$CONTAINER_NAME"
# The container shell script is intentionally kept literal until Docker runs it.
# shellcheck disable=SC2016
if timeout -k 30 "$E2E_DOCKER_TIMEOUT" docker run --rm --no-healthcheck \
  --name "$CONTAINER_NAME" \
  --memory="$E2E_DOCKER_MEM" \
  --cpus="$E2E_DOCKER_CPUS" \
  --cpu-shares="$E2E_DOCKER_CPU_SHARES" \
  -v "$PWD:/app:ro" \
  -v "$E2E_GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$E2E_GO_BUILD:/usr/local/share/go/cache" \
  -v "$RUN_DIR:/project-tmp" \
  -w /app \
  -e CGO_ENABLED=0 \
  -e GOFLAGS=-buildvcs=false \
  casjaysdev/go:latest sh -c '
    set -eu
    apk add --no-cache chromium >/dev/null
    test_uid=$(id -u nobody)
    test_gid=$(id -g nobody)
    chown -R "$test_uid:$test_gid" /usr/local/share/go/pkg/mod /usr/local/share/go/cache /project-tmp
    exec setpriv --reuid="$test_uid" --regid="$test_gid" --clear-groups \
      env GOMODCACHE=/usr/local/share/go/pkg/mod \
      GOCACHE=/usr/local/share/go/cache \
      HOME=/project-tmp \
      TMPDIR=/project-tmp \
      go test -timeout 45m -tags e2e -v ./tests/e2e/...
  ' >"$LOG" 2>&1; then
  tail -n 40 "$LOG"
else
  status=$?
  tail -n 40 "$LOG" >&2
  exit "$status"
fi
