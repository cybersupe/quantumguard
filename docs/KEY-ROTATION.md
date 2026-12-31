# Changing secrets

Do this once a year, when someone with access leaves, and at once after a suspected leak. Enter secrets only in Render, Vercel, Neon or GitHub. Never in a chat, a ticket or a file of the project.

## Signing key (`JWT_SECRET_KEY`)

It signs sessions and seals two-step secrets. Nobody is signed out if you follow the order.

1. Make a new value: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
2. In Render, set `JWT_SECRET_KEY_PREVIOUS` to the old value and `JWT_SECRET_KEY` to the new one. Deploy.
3. With both values and `DATABASE_URL` set in your own terminal, run `python ops/reseal_two_step.py`. It also covers company sign-in, integrations and the collector authority. Without it no new collector can enroll.
4. After 24 hours, remove `JWT_SECRET_KEY_PREVIOUS` and deploy.

**After a leak:** do step 2 and 3, then remove the previous value at once instead of waiting. Everyone must sign in again, and that is what you want. If the database leaked too, two-step secrets are known: reset them and tell the people concerned.

`tests/test_sessions.py::test_key_rotation_keeps_people_signed_in_and_two_step_working` tests this order.

## The others

| Secret | How | Effect |
|---|---|---|
| Database password | Neon or Render: reset it, change `DATABASE_URL`, deploy | Short outage |
| Organization API keys | Owner or admin: Team, API keys, revoke and create | The old key stops at once |
| `MONITOR_KEY` | Change it in Render and in the GitHub secret together | Scheduled checks pause in between |
| Zoho | Delete the client in the Zoho API console, make a new one (DEPLOYMENT.md) | No e-mail in between |
| Firebase service account | Google Cloud, IAM, Service accounts: add a key, change `FIREBASE_ADMIN_SDK_JSON`, delete the old key | None |
| Stripe key and webhook secret | Stripe: roll the key. Not in use during the beta | None |
| Firebase web key | Not a secret. Restrict it to our addresses in Google Cloud | |

`python ops/secret_scan.py` reads every commit on every branch for forgotten credentials. It also runs in CI.
