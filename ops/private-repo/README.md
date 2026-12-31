# Copy this folder into a PRIVATE GitHub repository

It backs up the live database every night and can move it to another server. Never put it in the public repository: the backups hold personal data.

Settings, Secrets and variables, Actions, New repository secret. Only you type these in:

| Secret | Value |
|---|---|
| `DATABASE_URL` | The live database, pooling off. For the first backup: Render's **external** address |
| `BACKUP_PASSPHRASE` | A long passphrase. Keep it in your password manager too: without it no backup can be opened |
| `OLD_URL`, `NEW_URL` | Only for a move. Delete them afterwards |

- **Backup** runs every night, or by hand: Actions, Backup, Run workflow. A green run means that the copy was restored into an empty database and matched. GitHub keeps each file for 30 days.
- **Move database**: see docs/DATABASE-MOVE.md in the project.

Open a backup: `gpg -d backup.dump.gpg > backup.dump`, then `ops/backup.sh --verify` or `pg_restore`.
