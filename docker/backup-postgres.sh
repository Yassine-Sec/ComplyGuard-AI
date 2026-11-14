#!/bin/sh
set -euo pipefail
umask 077
: "${COMPLYGUARD_BACKUP_AGE_RECIPIENT:?Set an age recipient before enabling PostgreSQL backups}"
: "${PGHOST:?Set PGHOST}"
: "${PGDATABASE:?Set PGDATABASE}"
: "${PGUSER:?Set PGUSER}"

mkdir -p /backups
chmod 700 /backups
stamp=$(date -u +%Y%m%dT%H%M%SZ)
final="/backups/complyguard-${stamp}.dump.age"
tmp="${final}.partial"
dump_tmp=""
verify_dir=""
trap 'rm -f "$tmp"; if [ -n "$dump_tmp" ]; then rm -f "$dump_tmp"; fi; if [ -n "$verify_dir" ]; then rm -rf "$verify_dir"; fi' EXIT HUP INT TERM

s3_copy() {
    source_path=$1
    destination_path=$2
    shift 2
    if [ -n "${AWS_ENDPOINT_URL_S3:-}" ]; then
        aws s3 cp "$source_path" "$destination_path" --endpoint-url "$AWS_ENDPOINT_URL_S3" "$@"
    else
        aws s3 cp "$source_path" "$destination_path" "$@"
    fi
}

dump_tmp=$(mktemp /tmp/complyguard-db-dump.XXXXXX)
pg_dump --format=custom --no-owner --no-acl > "$dump_tmp"
if [ ! -s "$dump_tmp" ]; then
    printf 'pg_dump produced an empty archive; refusing to publish a backup.\n' >&2
    exit 1
fi
pg_restore --list "$dump_tmp" > /dev/null
age --encrypt --recipient "$COMPLYGUARD_BACKUP_AGE_RECIPIENT" "$dump_tmp" > "$tmp"
rm -f "$dump_tmp"
dump_tmp=""
chmod 600 "$tmp"
mv "$tmp" "$final"
archive_name=$(basename "$final")
(cd /backups && sha256sum "$archive_name" > "${archive_name}.sha256")
chmod 600 "/backups/${archive_name}.sha256"

: "${COMPLYGUARD_BACKUP_S3_URI:?Set a private S3-compatible bucket URI before enabling scheduled backups}"
: "${AWS_REGION:?Set AWS_REGION for the backup destination}"
remote="${COMPLYGUARD_BACKUP_S3_URI%/}"
s3_copy "$final" "${remote}/${archive_name}" --only-show-errors --sse AES256
s3_copy "${final}.sha256" "${remote}/${archive_name}.sha256" --only-show-errors --sse AES256

# Read the remote object back and compare its digest before reporting success.
verify_dir=$(mktemp -d /tmp/complyguard-backup-check.XXXXXX)
s3_copy "${remote}/${archive_name}" "${verify_dir}/${archive_name}" --only-show-errors
local_hash=$(sha256sum "$final" | awk '{print $1}')
remote_hash=$(sha256sum "${verify_dir}/${archive_name}" | awk '{print $1}')
if [ "$local_hash" != "$remote_hash" ]; then
    printf 'Remote backup digest mismatch for %s\n' "$archive_name" >&2
    exit 1
fi

date -u +%s > /backups/.last-success.tmp
mv /backups/.last-success.tmp /backups/.last-success
find /backups -type f -name 'complyguard-*.dump.age*' -mtime "+${COMPLYGUARD_BACKUP_RETENTION_DAYS:-30}" -delete
printf 'Encrypted PostgreSQL backup created and remote digest verified: %s\n' "$archive_name"
