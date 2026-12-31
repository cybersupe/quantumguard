#!/bin/sh
# Back up a PostgreSQL database, then prove that the copy can be restored and is the same.
#   DATABASE_URL=...  SCRATCH_URL=...  ops/backup.sh folder
# SCRATCH_URL is an EMPTY throwaway database. It is filled with the copy and compared with the original: the number of
# rows, a digest of the contents of every table, and the access rules.
# The copy holds personal data: keep it encrypted and off shared drives.
# To check an old backup file again:  SCRATCH_URL=...  ops/backup.sh --verify file.dump
# To compare two databases and change nothing:  DATABASE_URL=...  SCRATCH_URL=...  ops/backup.sh --compare
set -eu
: "${SCRATCH_URL:?}"
export PGTZ=UTC PGOPTIONS="-c extra_float_digits=3"
umask 077
# Not copied: sessions (people sign in again after a restore) and counters
short="sessions rate_limits auth_failures"
hash() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
empty() {
  tables=$(psql "$SCRATCH_URL" -Atc "select count(*) from pg_tables where schemaname='public'") || { echo "The scratch database cannot be reached. Nothing was done."; exit 1; }
  [ "$tables" = 0 ] || { echo "The scratch database is not empty. Nothing was done."; exit 1; }
}
restore() {
  # Roles belong to the server, not to the backup, and the access rules name this one
  psql "$SCRATCH_URL" -qc "do \$\$ begin if not exists (select 1 from pg_roles where rolname = 'quantumguard_tenant') then create role quantumguard_tenant nologin; end if; end \$\$"
  pg_restore --exit-on-error --single-transaction --no-owner --no-acl --dbname="$SCRATCH_URL" "$1"
}
content() {
  for t in $(psql "$1" -Atc "select tablename from pg_tables where schemaname='public' order by tablename collate \"C\""); do
    case " $short " in *" $t "*) continue;; esac
    psql "$1" -Atc "select '$t', count(*), md5(coalesce(string_agg(md5(t::text), '' order by md5(t::text) collate \"C\"), '')) from \"$t\" t"
  done
  psql "$1" -Atc "select 'access rules', count(*), md5(coalesce(string_agg(tablename || policyname || coalesce(qual, ''), '' order by tablename collate \"C\"), '')) from pg_policies where schemaname='public'"
}

if [ "${1:-}" = --verify ]; then
  [ "$(hash "$2")" = "$(cut -d' ' -f1 "$2.sha256")" ] || { echo "The backup file is damaged: its checksum does not match."; exit 1; }
  empty; restore "$2"; content "$SCRATCH_URL" > "$2.now"
  if cmp -s "$2.now" "$2.contents"; then rm "$2.now"; echo "Backup file is intact and restores to the recorded contents: $2"; exit 0; fi
  echo "The restored contents differ from what was recorded. Compare $2.contents and $2.now"; exit 1
fi

: "${DATABASE_URL:?}"
[ "$DATABASE_URL" != "$SCRATCH_URL" ] || { echo "SCRATCH_URL must be a different database"; exit 1; }
if [ "${1:-}" = --compare ]; then
  work=$(mktemp -d); content "$DATABASE_URL" > "$work/one"; content "$SCRATCH_URL" > "$work/two"
  if cmp -s "$work/one" "$work/two"; then cat "$work/one"; rm -r "$work"; echo "Both databases hold the same."; exit 0; fi
  diff "$work/one" "$work/two" || true; rm -r "$work"; echo "They differ in the tables above."; exit 1
fi
empty; mkdir -p "${1:-backups}"
file="${1:-backups}/backup-$(date -u +%Y%m%d-%H%M%S).dump"
set -- ; for t in $short; do set -- "$@" "--exclude-table-data=$t"; done
pg_dump --format=custom --no-owner --no-acl "$@" --file="$file" "$DATABASE_URL"
restore "$file"
content "$DATABASE_URL" > "$file.source"; content "$SCRATCH_URL" > "$file.contents"
if cmp -s "$file.source" "$file.contents"; then rm "$file.source"; echo "$(hash "$file")  $(basename "$file")" > "$file.sha256"
  echo "Backup restored and matched: $file"; cat "$file.contents"; else
  echo "Contents differ. People may have used the site during the backup. Compare $file.source and $file.contents"; exit 1; fi
