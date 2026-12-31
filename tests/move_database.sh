#!/bin/sh
# Rehearses ops/move_database.sh between two throwaway databases on one server:  ADMIN_URL=postgresql://user:pw@host:port  sh tests/move_database.sh
set -eu
cd "$(dirname "$0")/.."; work=$(mktemp -d); failed=0
a() { psql "$ADMIN_URL/postgres" -qAt -v ON_ERROR_STOP=1 -c "$1"; }
for d in qg_move_old qg_move_new; do a "drop database if exists $d with (force)"; a "create database $d"; done
export OLD_URL="$ADMIN_URL/qg_move_old" NEW_URL="$ADMIN_URL/qg_move_new"
q() { psql "$1" -qAt -v ON_ERROR_STOP=1 -c "$2" 2>&1; }
ok() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: '$2' instead of '$3'"; failed=1; fi; }
move() { sh ops/move_database.sh "$1" "$work" >"$work/log" 2>&1 && echo yes || echo no; }
q "$OLD_URL" "create table users(id serial primary key, email text unique not null, at timestamptz default now(), score double precision); create table scans(id serial primary key, user_id int references users on delete cascade, result jsonb);
  insert into users(email, score) select 'p' || i || '@example.com', random() from generate_series(1, 500) i; insert into users(email) values ('తెలుగు@example.com'), (E'quote''s\\\\slash@example.com'); insert into scans(user_id, result) select i, jsonb_build_object('n', i) from generate_series(1, 400) i"

ok "check says ready" "$(move check)" yes
ok "check changes nothing" "$(q "$OLD_URL" "insert into scans(user_id) values (1) returning 'written'")" written
q "$NEW_URL" "create table other(x int)"; ok "a database in use is refused" "$(move check)" no; ok "copy into it is refused" "$(move copy)" no
ok "and the old one accepts changes again" "$(q "$OLD_URL" "insert into scans(user_id) values (2) returning 'written'")" written
q "$NEW_URL" "drop table other"
ok "a pooled address is refused" "$(NEW_URL="postgresql://u@ep-x-pooler.example/db" move check)" no
ok "copy" "$(move copy)" yes; tail -1 "$work/log"
ok "the old one refuses changes" "$(q "$OLD_URL" "insert into users(email) values ('late@example.com')" | grep -c read-only)" 1
ok "and still shows data" "$(q "$OLD_URL" "select count(*) from users")" 502
ok "compare finds no difference" "$(move compare)" yes
ok "numbering continues on the new one" "$(q "$NEW_URL" "insert into users(email) values ('new@example.com') returning id")" 503
ok "links between tables are enforced" "$(q "$NEW_URL" "insert into scans(user_id) values (9999)" | grep -c 'foreign key')" 1
ok "compare notices one new row" "$(move compare)" no
ok "going back with the new data" "$(move return)" yes; tail -1 "$work/log"
ok "the new row is on the old one" "$(q "$OLD_URL" "select count(*) from users where email = 'new@example.com'")" 1
ok "which accepts changes" "$(q "$OLD_URL" "insert into users(email) values ('after@example.com') returning id")" 504
ok "its former contents are kept" "$(q "$OLD_URL" "select count(*) from $(q "$OLD_URL" "select nspname from pg_namespace where nspname like 'before_return%'").users")" 502
q "$NEW_URL" "drop schema public cascade; create schema public"; OLD_URL="$OLD_URL" move copy >/dev/null
ok "simple way back: unfreeze" "$(move unfreeze)$(q "$OLD_URL" "insert into users(email) values ('u@example.com') returning 'written'")" yeswritten
for d in qg_move_old qg_move_new; do a "drop database $d with (force)"; done; rm -r "$work"; exit $failed
