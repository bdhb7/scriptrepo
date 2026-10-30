#!/bin/sh
# Runs once, on first start of an empty data volume (docker-entrypoint-initdb.d).
# Creates least-privilege roles:
#   sr_migrator - owns the schema, runs Alembic migrations (DDL)
#   sr_app      - application: DML only, no DDL; audit_log is INSERT/SELECT only
#   sr_raw      - raw endpoint: read-only + counters (grants added by migrations)
# None of them is a superuser.
set -eu

: "${MIGRATOR_DB_PASSWORD:?}" "${APP_DB_PASSWORD:?}" "${RAW_DB_PASSWORD:?}"
DATABASES="${SR_DATABASES:-scriptrepo}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    -v migrator_pw="$MIGRATOR_DB_PASSWORD" -v app_pw="$APP_DB_PASSWORD" \
    -v raw_pw="$RAW_DB_PASSWORD" <<'EOSQL'
CREATE ROLE sr_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'migrator_pw';
CREATE ROLE sr_app      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_pw';
CREATE ROLE sr_raw      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'raw_pw';
EOSQL

for db in $DATABASES; do
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<EOSQL
CREATE DATABASE "$db" OWNER sr_migrator;
REVOKE ALL ON DATABASE "$db" FROM PUBLIC;
GRANT CONNECT ON DATABASE "$db" TO sr_app, sr_raw;
EOSQL
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" <<'EOSQL'
ALTER SCHEMA public OWNER TO sr_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sr_app, sr_raw;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
ALTER DEFAULT PRIVILEGES FOR ROLE sr_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sr_app;
ALTER DEFAULT PRIVILEGES FOR ROLE sr_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO sr_app;
EOSQL
done
