#!/usr/bin/env bash
# Restore an encrypted backup into a database (as the PostgreSQL superuser).
#
#   docker compose --profile tools run --rm \
#       -v /path/to/age-key.txt:/restore/identity.txt:ro \
#       backup restore.sh /backups/scriptrepo-20250101T020000Z.dump.age [target_db]
#
# target_db defaults to "scriptrepo_restore_test", a scratch database, so the routine
# restore *test* never touches production. To restore production itself, stop app/raw/
# worker first and pass "scriptrepo" together with --replace (drops and recreates it).
# Decryption key (mounted only for the restore): /restore/identity.txt (age) or
# /restore/private.asc (GPG secret key, exported with gpg --export-secret-keys --armor).
set -euo pipefail

replace=0
args=()
for a in "$@"; do
    if [[ "$a" == "--replace" ]]; then replace=1; else args+=("$a"); fi
done
file=${args[0]:?usage: restore.sh <backup file> [target_db] [--replace]}
target=${args[1]:-scriptrepo_restore_test}

[[ "$target" =~ ^[a-z_][a-z0-9_]*$ ]] || { echo "restore: invalid database name" >&2; exit 2; }

if [[ -f "$file.sha256" ]]; then
    (cd "$(dirname "$file")" && sha256sum -c --quiet "$(basename "$file").sha256")
    echo "restore: checksum OK"
fi

decrypt() {
    case "$file" in
        *.age) age -d -i /restore/identity.txt "$file" ;;
        *.gpg)
            export GNUPGHOME=/tmp/gnupg
            mkdir -p -m 700 "$GNUPGHOME"
            gpg --batch --quiet --import /restore/private.asc
            gpg --batch --quiet --decrypt "$file" ;;
        *) echo "restore: unknown file type" >&2; return 1 ;;
    esac
}

export PGUSER=postgres PGPASSWORD="$POSTGRES_PASSWORD" PGDATABASE=postgres
exists=$(psql -tAc "SELECT 1 FROM pg_database WHERE datname = '$target'")
if [[ -n "$exists" ]]; then
    if [[ "$target" == "scriptrepo" && $replace -ne 1 ]]; then
        echo "restore: refusing to overwrite production without --replace" >&2; exit 3
    fi
    echo "restore: dropping existing database $target"
    psql -v ON_ERROR_STOP=1 -c "DROP DATABASE \"$target\" WITH (FORCE)"
fi
# Same ownership/privileges as deploy/postgres/init/01-roles.sh (roles are cluster-wide
# and already exist; the dump restores grants and default privileges).
psql -v ON_ERROR_STOP=1 <<SQL
CREATE DATABASE "$target" OWNER sr_migrator;
REVOKE ALL ON DATABASE "$target" FROM PUBLIC;
GRANT CONNECT ON DATABASE "$target" TO sr_app, sr_raw;
SQL
psql -v ON_ERROR_STOP=1 -d "$target" -c "CREATE EXTENSION IF NOT EXISTS pg_trgm"

decrypt | pg_restore --dbname="$target" --exit-on-error --no-password
echo "restore: restored into $target"
psql -d "$target" -tAc "SELECT 'users=' || count(*) FROM users UNION ALL SELECT 'scripts=' || count(*) FROM scripts UNION ALL SELECT 'script_versions=' || count(*) FROM script_versions UNION ALL SELECT 'audit_log=' || count(*) FROM audit_log"
echo "restore: next, verify the audit hash chain (see README > Backup)."
