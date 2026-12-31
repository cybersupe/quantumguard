# Moving the live database from Render to Neon

Prepared December 31, 2026. **Not done yet.** The founder starts it. The free Render database expires around January 27, 2027 and is deleted 14 days later. Do the move by January 20.

Tested on test machines: the real version 3 server was moved with accounts, a person stayed signed in, signed in again, and new accounts were brought back to the old database. `tests/move_database.sh` repeats the database part on every change. Not tested: the real Render and Neon servers.

## Before

1. **Release the small repair in branch `v3/fix-database`.** Neon sleeps after five quiet minutes and closes connections. Without the repair the next visitor gets an error.
2. **Neon:** create a project. Choose the PostgreSQL version Render shows, or a newer one, and a region near the Render service. Under Connect, switch **Connection pooling off** and copy the address.
3. **Private repository:** create one, for example `quantumguard-ops`, and copy the folder `ops/private-repo` into it. The scripts it uses must be on `main` of the project. Set the secrets its README names: `OLD_URL` is Render's external address, `NEW_URL` is Neon's.
4. Run **Backup** once. Keep the file and the passphrase.
5. Run **Move database** with `check`. It must say "Ready".

## The move, at a quiet time. About 10 minutes

1. Run `copy`. The old database becomes read-only, everything is copied, and every table is compared. If anything fails, the old one is released again by itself.
2. From here until step 4 the site shows errors when people sign up or save. The server cannot restart on the read-only database, so go on at once.
3. In Render, Environment: set `DATABASE_URL` to Neon's address. Save and deploy.
4. When `/health` says healthy: sign in, open an old scan, make a new one.
5. Set the private repository's `DATABASE_URL` to Neon's address, run Backup, and delete `OLD_URL` and `NEW_URL`.

`JWT_SECRET_KEY` stays the same, so people stay signed in. Passwords and scans move as they are.

## Going back

| When | Do |
|---|---|
| Nothing new was saved on Neon | Run `unfreeze`. Put the old `DATABASE_URL` back and deploy |
| People have already saved things on Neon | Suspend the Render service. Run `return`: it brings everything to the old database and keeps the former contents aside. Put the old address back, deploy, resume |

Keep the old database until it expires. Do not delete it by hand.

## Afterwards

Neon's free plan keeps only a few hours of history, so the nightly backup is the real one. Once a month download a backup and check it with `ops/backup.sh --verify`. In Neon, look at the compute hours used: when a month's free hours are gone, the database stops until the next month.
