#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is required for database compatibility checks" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: the Docker daemon is unavailable" >&2
  exit 1
fi

random_suffix() {
  head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8
}

new_name() {
  printf 'redxt-%s' "$(random_suffix)"
}

NETWORK_NAME="$(new_name)"
POSTGRES_NAME="$(new_name)"
MYSQL_NAME="$(new_name)"
MARIADB_NAME="$(new_name)"
LIBSQL_NAME="$(new_name)"
MSSQL_NAME="$(new_name)"
RUNNER_NAME="$(new_name)"
MSSQL_PASSWORD="Aa1!$(openssl rand -hex 24)"

cleanup() {
  for name in "$RUNNER_NAME" "$MSSQL_NAME" "$LIBSQL_NAME" "$MARIADB_NAME" "$MYSQL_NAME" "$POSTGRES_NAME"; do
    if docker container inspect "$name" >/dev/null 2>&1; then
      docker rm -f -- "$name" >/dev/null
    fi
  done
  if docker network inspect "$NETWORK_NAME" >/dev/null 2>&1; then
    docker network rm "$NETWORK_NAME" >/dev/null
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker network create "$NETWORK_NAME" >/dev/null
docker run --detach --rm --name "$POSTGRES_NAME" --network "$NETWORK_NAME" \
  --env POSTGRES_USER=redxt --env POSTGRES_DB=redxt --env POSTGRES_HOST_AUTH_METHOD=trust \
  postgres:18-alpine >/dev/null
docker run --detach --rm --name "$MYSQL_NAME" --network "$NETWORK_NAME" \
  --env MYSQL_ALLOW_EMPTY_PASSWORD=yes --env MYSQL_DATABASE=redxt \
  mysql:8.4 >/dev/null
docker run --detach --rm --name "$MARIADB_NAME" --network "$NETWORK_NAME" \
  --env MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 --env MARIADB_DATABASE=redxt \
  mariadb:11.8 >/dev/null
docker run --detach --rm --name "$LIBSQL_NAME" --network "$NETWORK_NAME" \
  ghcr.io/tursodatabase/libsql-server:latest >/dev/null
docker run --detach --rm --name "$MSSQL_NAME" --network "$NETWORK_NAME" \
  --env ACCEPT_EULA=Y --env MSSQL_PID=Developer --env MSSQL_SA_PASSWORD="$MSSQL_PASSWORD" \
  mcr.microsoft.com/mssql/server:2022-latest >/dev/null

POSTGRES_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$POSTGRES_NAME")"
MYSQL_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$MYSQL_NAME")"
MARIADB_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$MARIADB_NAME")"
LIBSQL_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$LIBSQL_NAME")"
MSSQL_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$MSSQL_NAME")"
REDXT_COMPAT_LIBSQL_URL="http://${LIBSQL_IP}:8080"
REDXT_COMPAT_POSTGRES_URL="postgres://redxt@${POSTGRES_IP}:5432/redxt?sslmode=disable"
REDXT_COMPAT_MYSQL_DSN="root@tcp(${MYSQL_IP}:3306)/redxt?parseTime=true&loc=UTC"
REDXT_COMPAT_MARIADB_DSN="root@tcp(${MARIADB_IP}:3306)/redxt?parseTime=true&loc=UTC"
REDXT_COMPAT_MSSQL_URL="sqlserver://sa:${MSSQL_PASSWORD}@${MSSQL_IP}:1433?database=master&encrypt=disable"
unset MSSQL_PASSWORD
export REDXT_COMPAT_LIBSQL_URL REDXT_COMPAT_POSTGRES_URL REDXT_COMPAT_MYSQL_DSN
export REDXT_COMPAT_MARIADB_DSN REDXT_COMPAT_MSSQL_URL

docker run --rm --name "$RUNNER_NAME" --network "$NETWORK_NAME" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  --volume "$PWD:/app:ro" --workdir /app \
  --env CGO_ENABLED=0 --env GOFLAGS=-buildvcs=false \
  --env REDXT_COMPAT_LIBSQL_URL --env REDXT_COMPAT_POSTGRES_URL \
  --env REDXT_COMPAT_MYSQL_DSN --env REDXT_COMPAT_MARIADB_DSN \
  --env REDXT_COMPAT_MSSQL_URL \
  casjaysdev/go:latest go run ./tests/database_compatibility
