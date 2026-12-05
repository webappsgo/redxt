#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${TZ:-}" ]]; then
  if [[ ! "$TZ" =~ ^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$ || ! -f "/usr/share/zoneinfo/$TZ" ]]; then
    echo "Invalid TZ value; expected a timezone from /usr/share/zoneinfo." >&2
    exit 1
  fi
  ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime
  printf '%s\n' "$TZ" >/etc/timezone
fi

DB_NAME="${DB_NAME:-redxt}"
DB_USER="${DB_USER:-redxt}"
if [[ ! "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ || ! "$DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
  echo "DB_NAME and DB_USER must be lowercase PostgreSQL identifiers." >&2
  exit 1
fi
if [[ -n "${DB_PASSWORD:-}" && ! "$DB_PASSWORD" =~ ^[a-fA-F0-9]{32,128}$ ]]; then
  echo "DB_PASSWORD must contain 32 to 128 hexadecimal characters." >&2
  exit 1
fi

PG_BIN=/usr/local/lib/postgresql-bin
PG_DATA=/data/db/postgres
PASSWORD_FILE="$PG_DATA/app-password"

mkdir -p "$PG_DATA" /data/db/valkey /data/log/postgres /run/postgresql /run/valkey
chown -R postgres:postgres "$PG_DATA" /data/log/postgres /run/postgresql
chown -R valkey:redxt /data/db/valkey /run/valkey
chmod 700 "$PG_DATA"
chmod 770 /run/valkey

if [[ ! -f "$PG_DATA/PG_VERSION" ]]; then
  echo "Initializing PostgreSQL database..."
  su -s /bin/sh postgres -c "$PG_BIN/initdb --auth-local=trust -D '$PG_DATA'"
  install -o postgres -g postgres -m 600 \
    /usr/share/redxt/postgres/postgresql.conf "$PG_DATA/postgresql.conf"
  su -s /bin/sh postgres -c \
    "$PG_BIN/pg_ctl -D '$PG_DATA' -l /data/log/postgres/init.log -w start"

  DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -hex 24)}"
  (
    umask 077
    printf '%s' "$DB_PASSWORD" >"$PASSWORD_FILE"
  )
  chown postgres:postgres "$PASSWORD_FILE"
  su -s /bin/sh postgres -c "$PG_BIN/psql -v ON_ERROR_STOP=1" <<SQL
CREATE USER $DB_USER WITH PASSWORD '$DB_PASSWORD';
CREATE DATABASE $DB_NAME OWNER $DB_USER;
SQL
  sed -i \
    's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   scram-sha-256/' \
    "$PG_DATA/pg_hba.conf"
  su -s /bin/sh postgres -c "$PG_BIN/pg_ctl -D '$PG_DATA' -w stop"
fi

if [[ ! -f "$PASSWORD_FILE" ]]; then
  echo "PostgreSQL credential file is missing; refusing to start." >&2
  exit 1
fi
DB_PASSWORD="$(cat "$PASSWORD_FILE")"
if [[ ! "$DB_PASSWORD" =~ ^[a-fA-F0-9]{32,128}$ ]]; then
  echo "PostgreSQL credential file has an invalid format." >&2
  exit 1
fi
export DATABASE_URL="postgresql://${DB_USER}:${DB_PASSWORD}@/${DB_NAME}?host=/run/postgresql"

exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
