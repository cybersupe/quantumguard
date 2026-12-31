#!/bin/sh
# Move the live database to another PostgreSQL server, for example from Render to Neon. See docs/DATABASE-MOVE.md.
#   OLD_URL=...  NEW_URL=...  sh ops/move_database.sh check      both can be reached, the new one is empty. Changes nothing
#   OLD_URL=...  NEW_URL=...  sh ops/move_database.sh copy       stops writing on the old one, copies, compares everything
#   OLD_URL=...  NEW_URL=...  sh ops/move_database.sh compare    compares again. Changes nothing
#   OLD_URL=...               sh ops/move_database.sh unfreeze   allows writing on the old one again: the way back
#   OLD_URL=...  NEW_URL=...  sh ops/move_database.sh return     brings what was written on the new one back to the old one
# The old data is never deleted. Use addresses without connection pooling ("-pooler" in Neon's).
set -eu
here=$(dirname "$0"); step=${1:-}; dir=${2:-backups}
: "${OLD_URL:?}"
say() { echo "$*"; }
stop() { echo "$*"; exit 1; }
# A frozen database refuses changes to every new connection, also ours, unless we say otherwise
sql() { PGOPTIONS="-c default_transaction_read_only=off" psql "$1" -v ON_ERROR_STOP=1 -qAt -c "$2"; }
version() { sql "$1" "select current_setting('server_version_num')::int / 10000"; }
freeze() {
  name=$(sql "$OLD_URL" "select quote_ident(current_database())")
  sql "$OLD_URL" "alter database $name set default_transaction_read_only = $1"
  # Connections opened before keep the old setting, so close them. The site opens new ones by itself
  sql "$OLD_URL" "select count(pg_terminate_backend(pid)) from pg_stat_activity where datname = current_database() and usename = current_user and pid <> pg_backend_pid()" >/dev/null
}
both() {
  : "${NEW_URL:?}"
  [ "$OLD_URL" != "$NEW_URL" ] || stop "OLD_URL and NEW_URL are the same."
  case "$NEW_URL$OLD_URL" in *-pooler*) stop "Use the address with connection pooling switched off.";; esac
  old=$(version "$OLD_URL") || stop "The old database cannot be reached. Nothing was done."
  new=$(version "$NEW_URL") || stop "The new database cannot be reached. Nothing was done."
  tool=$(pg_dump --version | sed 's/.*) \([0-9]*\).*/\1/')
  [ "$new" -ge "$old" ] || stop "The new server runs PostgreSQL $new, older than the present $old. Nothing was done."
  [ "$tool" -ge "$old" ] && [ "$tool" -ge "$new" ] || stop "pg_dump here is version $tool. It must be at least $new. Nothing was done."
}

case "$step" in
check)
  both
  [ "$(sql "$NEW_URL" "select count(*) from pg_tables where schemaname='public'")" = 0 ] || stop "The new database is not empty."
  say "Ready. PostgreSQL $old to $new, $(sql "$OLD_URL" "select pg_size_pretty(pg_database_size(current_database())) || ', ' || (select count(*) from pg_tables where schemaname='public') || ' tables'")." ;;
copy)
  both
  freeze on; say "The old database is read-only now. The site can show data but cannot save."
  if DATABASE_URL="$OLD_URL" SCRATCH_URL="$NEW_URL" sh "$here/backup.sh" "$dir"; then
    say "Copied and compared. Now change DATABASE_URL at the host. To go back instead: unfreeze."
  else freeze off; stop "The copy failed. The old database accepts changes again and the site works as before."; fi ;;
compare) both; DATABASE_URL="$OLD_URL" SCRATCH_URL="$NEW_URL" sh "$here/backup.sh" --compare ;;
unfreeze) freeze off; say "The old database accepts changes again." ;;
return)
  both
  aside="before_return_$(date -u +%Y%m%d_%H%M%S)"
  freeze off
  sql "$OLD_URL" "begin; alter schema public rename to $aside; create schema public; commit" 
  if DATABASE_URL="$NEW_URL" SCRATCH_URL="$OLD_URL" sh "$here/backup.sh" "$dir"; then
    say "The old database has everything from the new one. Its former contents are kept in the schema $aside. Now put the old DATABASE_URL back."
  else
    sql "$OLD_URL" "begin; drop schema public cascade; alter schema $aside rename to public; commit"
    stop "The return failed. The old database is as it was."; fi ;;
*) sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
