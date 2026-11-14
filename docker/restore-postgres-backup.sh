#!/bin/sh
set -eu
: "${COMPLYGUARD_BACKUP_IDENTITY_FILE:?Set the age identity file for restore}"
: "${COMPLYGUARD_RESTORE_DATABASE_URL:?Set an administrator URL for an empty restore database}"
: "${COMPLYGUARD_RESTORE_APP_URL:?Set the complyguard_app URL for post-restore checks}"
archive=${1:?Usage: restore-postgres-backup.sh BACKUP.dump.age}
archive_dir=$(CDPATH= cd -- "$(dirname -- "$archive")" && pwd)
archive_name=$(basename -- "$archive")
checksum="${archive_dir}/${archive_name}.sha256"
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
finalize_sql="${script_dir}/../backend/app/db/postgres/restore_finalize.sql"

if [ ! -f "$archive" ] || [ ! -f "$checksum" ] || [ ! -f "$finalize_sql" ]; then
    printf 'Archive, matching SHA-256 file, or restore finalization SQL is missing.\n' >&2
    exit 1
fi
(cd "$archive_dir" && sha256sum -c "${archive_name}.sha256")

target_objects=$(psql "$COMPLYGUARD_RESTORE_DATABASE_URL" --set=ON_ERROR_STOP=1 --tuples-only --no-align --command "SELECT count(*) FROM pg_tables WHERE schemaname='public'")
if [ "$target_objects" != "0" ]; then
    printf 'Restore target must be an empty database (found %s public tables).\n' "$target_objects" >&2
    exit 1
fi

roles_ready=$(psql "$COMPLYGUARD_RESTORE_DATABASE_URL" --set=ON_ERROR_STOP=1 --tuples-only --no-align --command "SELECT (EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_app' AND NOT rolsuper AND NOT rolbypassrls) AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_auth' AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin) AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_backup' AND rolcanlogin AND NOT rolsuper AND rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit) AND NOT pg_has_role('complyguard_app','complyguard_auth','MEMBER'))::text")
if [ "$roles_ready" != "true" ]; then
    printf 'Provision safe complyguard_app, complyguard_auth, and read-only complyguard_backup cluster roles before restore.\n' >&2
    exit 1
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT HUP INT TERM
age --decrypt --identity "$COMPLYGUARD_BACKUP_IDENTITY_FILE" "$archive" > "$tmp"
if [ ! -s "$tmp" ]; then
    printf 'Decrypted backup is empty; refusing to restore.\n' >&2
    exit 1
fi
pg_restore --exit-on-error --single-transaction --no-owner --no-privileges --dbname="$COMPLYGUARD_RESTORE_DATABASE_URL" "$tmp"
psql "$COMPLYGUARD_RESTORE_DATABASE_URL" --set=ON_ERROR_STOP=1 --file="$finalize_sql"

tenant_count=$(psql "$COMPLYGUARD_RESTORE_DATABASE_URL" --set=ON_ERROR_STOP=1 --tuples-only --no-align --command 'SELECT count(*) FROM tenants')
unscoped_tenant_count=$(psql "$COMPLYGUARD_RESTORE_APP_URL" --set=ON_ERROR_STOP=1 --tuples-only --no-align --command 'SELECT count(*) FROM tenants')
if [ "$unscoped_tenant_count" != "0" ]; then
    printf 'Restored runtime role can read tenant rows without tenant context.\n' >&2
    exit 1
fi
printf 'Restore succeeded: %s tenants; runtime RLS denies unscoped tenant reads. Record restore time and measured RPO/RTO.\n' "$tenant_count"
