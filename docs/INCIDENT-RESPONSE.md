# When something goes wrong

Written for one person at night. Read it once now. **Not practised yet:** do a dry run on staging before the first paying customer.

Today the founder does everything here. There is no on-call team, and we promise no reply time.

## First hour

1. **Write down the time** and what you saw. Keep notes with times until the end.
2. **How bad?**
   - *Severe:* someone else's data was seen or changed, or a secret leaked.
   - *Serious:* the service is down, or signing in is broken.
   - *Small:* everything else. It can wait for the morning.
3. **Stop it.** Pick what fits:

   | Problem | Action |
   |---|---|
   | You do not know what is happening, and data may be at risk | Render: suspend the service. Being offline is better than leaking |
   | A new release caused it | Roll back (DEPLOYMENT.md, "Go back"). Run `ops/before-rollback.sql` first |
   | One account is taken over | `UPDATE sessions SET ended_at = NOW() WHERE user_id = '…' AND ended_at IS NULL;` then ask the owner to reset the password |
   | All sessions must end | `UPDATE sessions SET ended_at = NOW() WHERE ended_at IS NULL;` |
   | An API key leaked | Team, API keys, revoke. Or `UPDATE api_keys SET revoked_at = NOW() WHERE prefix = '…';` |
   | A server secret leaked | KEY-ROTATION.md, "After a leak" |
   | Many scans block the server | Lower `MAX_SCANS_AT_ONCE` and the `QUOTA_` values |

4. **Keep the evidence** before you clean up. Save the Render logs, which disappear after a while, and make a backup with `ops/backup.sh`.

## Find out

The security log cannot be changed by the app. Times are UTC.

    SELECT at, actor_type, actor_id, org_id, action, target, outcome, ip FROM audit_log WHERE at > NOW() - INTERVAL '2 days' ORDER BY id;
    SELECT ip, COUNT(*) FROM audit_log WHERE outcome = 'denied' AND at > NOW() - INTERVAL '2 days' GROUP BY ip ORDER BY 2 DESC LIMIT 20;
    SELECT user_id, how, created_at, last_seen_at, ip, device FROM sessions WHERE ip = '…';

Reading a report is not in the log. Changes, sign-ins, exports, scans and refused access are. So you may not be able to say for sure what was read, and must say so.

## Tell people

If personal data was seen, lost or changed, **call a lawyer the same day**. Deadlines depend on where the people live. Under the GDPR it can be 72 hours to the authority. Alabama and other US states have their own laws for named kinds of data.

Tell the people concerned what happened, which data, what you did, and what they should do. Do not guess, and do not make it sound smaller than it is.

## Afterwards

Within a week, write one page: what happened, why, how it was noticed, what changes. Add a test that would have caught it. Update this page.
