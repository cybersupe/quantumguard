#!/bin/sh
# Back up a PostgreSQL database, then prove that the copy can be restored.
#   DATABASE_URL=...  SCRATCH_URL=...  ops/backup.sh folder
# SCRATCH_URL is an EMPTY throwaway database. It is filled with the copy and compared with the original.
# The copy holds personal data: keep it encrypted and off shared drives.
set -eu
: "${DATABASE_URL:?}" "${SCRATCH_URL:?}"
[ "$DATABASE_URL" != "$SCRATCH_URL" ] || { echo "SCRATCH_URL must be a different database"; exit 1; }
[ "$(psql "$SCRATCH_URL" -Atc "select count(*) from pg_stat_user_tables")" = 0 ] || { echo "The scratch database is not empty. Nothing was done."; exit 1; }
umask 077; mkdir -p "${1:-backups}"
file="${1:-backups}/backup-$(date -u +%Y%m%d-%H%M%S).dump"
pg_dump --format=custom --no-owner --no-acl --file="$file" "$DATABASE_URL"
pg_restore --exit-on-error --no-owner --no-acl --dbname="$SCRATCH_URL" "$file"
count() { for t in $(psql "$1" -Atc "select tablename from pg_tables where schemaname='public' order by 1"); do echo "$t $(psql "$1" -Atc "select count(*) from \"$t\"")"; done; }
count "$DATABASE_URL" > "$file.source"; count "$SCRATCH_URL" > "$file.copy"
if cmp -s "$file.source" "$file.copy"; then echo "Backup restored and matched: $file"; cat "$file.copy"; rm "$file.source"; else
  echo "Row counts differ. People may have used the site during the backup. Compare $file.source and $file.copy"; exit 1; fi
