# Putting 4.0 online

Nothing here has been done yet. The founder approves each release. Allow about an hour, and pick a quiet time.

## Before the day

1. **Decide where the database lives.** The free Render database expires around January 27, 2027. After that Render keeps it for 14 days, then deletes it. The free choice is Neon: its free plan does not expire. Use the address with **connection pooling switched off**, because the server has its own pool. Neon sleeps after five quiet minutes, and the server is built and tested for that. The steps are in DATABASE-MOVE.md.
2. **Back up and prove it.** Create an empty throwaway database, then:

       DATABASE_URL=<live> SCRATCH_URL=<empty> sh ops/backup.sh backups

   It must end with "Backup restored and matched". The file holds personal data, so keep it private. On Windows, use WSL or Docker, because the script needs `pg_dump`.
3. **Give the API its own address, `api.quantumguard.site`.** Without it nobody can sign in on the new site, because browsers send the session cookie only between addresses under one domain. In Render: Settings, Custom Domains, add it. Then create the CNAME record Render shows where your domain is managed. It is free and changes nothing for the live version. Wait until `https://api.quantumguard.site/health` answers.
4. **Check Stripe** for active subscriptions. The product is free now, and nobody should be charged by an old one.

## Settings on Render

| Name | Value | Without it |
|---|---|---|
| `ENVIRONMENT` | `production`, or not set | Any other word than `production`, `staging`, `development` or `test` stops the start |
| `FRONTEND_URL` | `https://quantumguard.site` | Links in e-mails use the default, which is the same |
| `PUBLIC_API_URLS` | `https://api.quantumguard.site` | Default. Company sign-in fails if it is wrong |
| `FIREBASE_PROJECT_ID` | Project ID from the Firebase console | Google sign-in fails, and without Zoho nobody can use organizations |
| `PLATFORM_ADMIN_EMAILS` | Your sign-in address | Nobody can open Administration, and the site refuses support requests |
| `SALES_EMAIL` | Where demo requests go | Requests are stored but not e-mailed |
| `SUPPORT_EMAIL` | Who is told about support requests | They wait in Administration without a message to you |
| `BILLING_ENABLED`, `STRIPE_TEAM_PRICE_ID` | Leave unset during the beta | Nothing is for sale |
| `MONITOR_KEY` | 32 or more random characters. Same value as the GitHub secret `MONITOR_KEY` | Scheduled checks run only while the server is awake |
| `ZOHO_*`, `MAIL_FROM` | See below | No confirmation, reset or alert e-mails. Only Google users can confirm their address |

Keep `DATABASE_URL`, `JWT_SECRET_KEY` and the Stripe values as they are. To change `JWT_SECRET_KEY`, follow KEY-ROTATION.md.

Remove `API_KEY` if it is still there. Its old value is public in the Git history.

For another domain, see DOMAIN-MOVE.md. On Vercel, set nothing for the present one. `REACT_APP_API_URL` must stay deleted. Check that Root Directory is `dashboard`. Framework, output folder and security headers come from `dashboard/vercel.mjs`. There must be no `vercel.json` beside it.

## Zoho e-mail

Do this yourself, because it creates secrets. Never paste them into a chat or a file in the project.

1. Sign in to Zoho Mail as the address that will send, for example `support@quantumguard.site`.
2. Open `https://api-console.zoho.com`, choose **Self Client** and create it. Note the client ID and secret.
3. Under **Generate Code**, enter the scope `ZohoMail.messages.CREATE,ZohoMail.accounts.READ`, choose 10 minutes and create the code.
4. Within those 10 minutes, exchange it in a terminal:

       curl -X POST "https://accounts.zoho.com/oauth/v2/token" -d grant_type=authorization_code -d client_id=ID -d client_secret=SECRET -d code=CODE

   Copy the `refresh_token` and the `access_token`.
5. Get the account number, called `accountId` in the answer:

       curl -H "Authorization: Zoho-oauthtoken ACCESS_TOKEN" https://mail.zoho.com/api/accounts

6. Enter `ZOHO_CLIENT_ID`, `ZOHO_CLIENT_SECRET`, `ZOHO_REFRESH_TOKEN`, `ZOHO_ACCOUNT_ID` and `MAIL_FROM` in Render.

If your Zoho address ends in `.in` or `.eu`, use that ending in every address above and set `ZOHO_DOMAIN`, for example `zoho.in`.

Then run `python ops/send_test_mail.py you@example.com` with the same settings. If the host allows port 465, `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD` and `MAIL_FROM` work too.

Sending limits depend on your Zoho plan. Zoho Mail is meant for people's own mail, so move to a transactional e-mail service before you send hundreds of messages a day.

## Release

1. Merge the pull request into `main` after all checks are green.
2. **Render first:** Manual Deploy, Deploy latest commit. Wait until `/health` shows `4.0.0`. The database changes itself at the start.
3. **Vercel next:** it builds from `main` by itself. Until it finishes, the old site talks to the new API. Scanning keeps working, but some account pages may not.
4. Check both together:

       python ops/check_deployment.py https://quantumguard.site https://api.quantumguard.site production

   "it uses the database to keep organizations apart" and "it can verify post-quantum handshakes" depend on the host. If the second one fails, switch the Render service to the Dockerfile, which is free too.
5. Compare the rules in `firestore.rules` with the live ones in Firebase, then publish them.

## Check

- [ ] Home page opens, and an old address such as `/scanner` leads to the right page
- [ ] Scan `psf/requests`; check a domain
- [ ] Register with a new address. The e-mail arrives, and not in spam
- [ ] Reset the password
- [ ] Sign in with Google
- [ ] Create an organization, invite a second address, accept
- [ ] Add your own domain, prove control, run a check
- [ ] Run "Scheduled checks" by hand in GitHub Actions
- [ ] Send a demo request and see it under Administration
- [ ] Open the demo

## Go back

- **Render:** open the previous deploy and choose Rollback.
- **Vercel:** open the previous deployment and choose Instant Rollback.

Run `ops/before-rollback.sql` on the database **first**. It ends open invitations and removes former members' names from organization scans, because version 3 protects neither.

3.0.0 runs on the 4.0 database; an automatic test does this on every change. While 3.0.0 runs:

- People with two-step sign-in **cannot sign in at all**. This is on purpose, because version 3 cannot ask for their second step. They get back in when 4.0 returns.
- Google users who started on 4.0 have no password there.

A mistake in 4.0 is often better fixed by a new version than by going back. Restore the backup only if data is damaged, because it loses everything since the backup.

## Staging

See STAGING.md.

## Every month

Run the backup and check that it restores. Look at the security log and open requests. Update dependencies on a branch. Check that an old backup is still good with `ops/backup.sh --verify`. In an incident, follow INCIDENT-RESPONSE.md.
