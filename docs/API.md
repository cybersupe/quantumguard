# API

The base address is shown in the documentation on the site. Written by `ops/api_docs.py` from the code; do not edit by hand.

Send a token as `Authorization: Bearer <token>`, or an organization key as `X-API-Key`. Keys work only for scanning. Errors look like `{"detail": "what went wrong"}`. Status 429 means that a limit was reached.

| Method | Address | What it does | Who | Fields |
|---|---|---|---|---|
| GET | `/` | Name and version | Anyone |  |
| GET | `/admin/leads` | Contact requests | Service administrator |  |
| PATCH | `/admin/leads/{lead_id}` | Mark a request | Service administrator | `status` |
| GET | `/admin/summary` | Totals | Service administrator |  |
| GET | `/admin/support` | Support requests, for the people who run QuantumGuard | Service administrator | `status` |
| GET | `/admin/support/{ticket_id}` | Read a support request | Service administrator |  |
| PATCH | `/admin/support/{ticket_id}` | Change the status of a support request | Service administrator | `status` |
| POST | `/admin/support/{ticket_id}/messages` | Answer a support request | Service administrator | `body` |
| POST | `/ai-fix` | Rule-based fix template for a finding (no AI model is called). | Anyone | `finding` |
| POST | `/analyze-tls` | Check a domain | Anyone. Token or `X-API-Key` raises the limit | `domain` |
| GET | `/assets` | List assets | Organization permission `scan:read` |  |
| POST | `/assets` | Add a domain or repository | Organization permission `scan:run` | `kind` `target` `name`? `importance`? |
| DELETE | `/assets/{asset_id}` | Remove an asset | Organization permission `scan:run` |  |
| PATCH | `/assets/{asset_id}` | Change name, importance or schedule | Organization permission `scan:run` | `name`? `importance`? `schedule`? |
| POST | `/assets/{asset_id}/verify` | Check the proof of control | Organization permission `scan:run` |  |
| POST | `/auth/change-password` | Change the password and end other sessions | Signed in | `current_password`? `new_password` |
| POST | `/auth/delete-account` | Delete the account, its private scans, and any organization where it is the only member. Scans it made for an organization that goes on stay there, without its name. | Signed in | `password`? `confirm` |
| GET | `/auth/export` | Download own data | Signed in |  |
| POST | `/auth/forgot-password` | Ask for a reset link | Anyone | `email` |
| POST | `/auth/google` | Exchange a Google (Firebase) ID token for a session. | Anyone | `id_token` |
| POST | `/auth/google/link` | Link Google to an account that has a password | Anyone | `password`? `link_token` |
| POST | `/auth/google/unlink` | Remove the Google link | Signed in |  |
| GET | `/auth/history` | Own scan scores | Signed in |  |
| POST | `/auth/import-history` | Bring over scores that Google sign-ins used to keep in Firestore. Works once, and only into your own list. | Signed in | `scans` |
| POST | `/auth/login` | Sign in with a password | Anyone | `email` `password` |
| POST | `/auth/logout` | End this session | Signed in |  |
| POST | `/auth/logout-all` | End every session | Signed in |  |
| GET | `/auth/me` | Who is signed in | Signed in |  |
| POST | `/auth/mfa/disable` | Turn it off | Signed in | `password`? `code` |
| POST | `/auth/mfa/enable` | Turn it on with a first code | Signed in | `code` |
| POST | `/auth/mfa/login` | Second step of signing in | Anyone | `code` `mfa_token` |
| POST | `/auth/mfa/setup` | Start two-step sign-in | Signed in | `password`? |
| PATCH | `/auth/profile` | Change name or e-mail alerts | Signed in | `name`? `email_alerts`? |
| POST | `/auth/reauth` | Confirm who you are before a sensitive step | Signed in | `password`? `id_token`? `code`? |
| POST | `/auth/register` | Create an account | Anyone | `email` `password` `name`? |
| POST | `/auth/resend-verification` | Send the confirmation again | Signed in |  |
| POST | `/auth/reset-password` | Set a new password with the link | Anyone | `token` `password` |
| GET | `/auth/sessions` | Signed-in devices | Signed in |  |
| DELETE | `/auth/sessions/{session_id}` | Sign one device out | Signed in |  |
| GET | `/auth/sso/callback` | Where the company's server sends the browser back | Anyone | `state` `code` `error` |
| POST | `/auth/sso/link` | Second half of the first company sign-in to an account that already exists. The person has just signed in to it. | Signed in |  |
| POST | `/auth/sso/start` | Start a company sign-in | Anyone | `email` `next`? `again`? |
| POST | `/auth/verify-email` | Confirm an address | Signed in | `token` |
| GET | `/badge/{owner}/{repo}` | Score badge as SVG | Anyone |  |
| POST | `/billing-info` | Plan, next billing date and usage for the billing page. | Signed in | `session_id`? |
| POST | `/check-agility` | How easily can the cryptography be changed? | Anyone. Token or `X-API-Key` raises the limit | `github_url` `github_token`? |
| GET | `/collector/ca` | Public certificate for the mTLS gateway | Anyone |  |
| POST | `/collector/enroll` | For collectors: trade the one-time code for a certificate | Anyone | `code` `csr` `host`? `platform`? `version`? |
| POST | `/collector/poll` | For collectors: ask for work and report progress | Anyone | `version`? `platform`? `host`? `stopped`? `job`? `done`? `total`? `networks`? `computer`? `clouds`? |
| POST | `/collector/renew` | For collectors: a new certificate | Anyone | `csr` |
| POST | `/collector/results` | For collectors: send what was found | Anyone | `job` `items`? `end`? `error`? |
| GET | `/collectors` | Collectors, scheduled scans and past runs | Organization permission `scan:read` |  |
| POST | `/collectors` | Add a collector and get its one-time code | Organization permission `collector:manage` | `name` |
| POST | `/collectors/resume` | End the emergency stop | Organization permission `collector:manage` |  |
| DELETE | `/collectors/scans/{scan_id}` | Cancel a scan or its schedule | Organization permission `scan:run` |  |
| POST | `/collectors/stop` | Emergency stop for every collector | Organization permission `scan:run` |  |
| DELETE | `/collectors/{collector_id}` | Delete a revoked collector and everything it found | Organization permission `collector:manage` |  |
| POST | `/collectors/{collector_id}/revoke` | Take away a collector's access | Organization permission `collector:manage` |  |
| POST | `/collectors/{collector_id}/scans` | Start or schedule an authorized scan | Organization permission `collector:manage` | `kind` `networks`? `ports`? `provider`? `per_second`? `every`? `authorized`? |
| POST | `/contact` | Send a contact or demo request | Anyone | `topic` `name` `email` `company`? `message`? `website`? |
| POST | `/create-checkout-session` | Start a payment. Off during the beta | Signed in | `session_id`? |
| POST | `/customer-portal` | Stripe customer pages | Signed in | `session_id`? |
| POST | `/demo/session` | Open the read-only demo | Anyone |  |
| GET | `/estate` | Overview of everything collectors found | Organization permission `scan:read` |  |
| GET | `/estate/cbom` | CBOM of the estate | Organization permission `scan:read` |  |
| GET | `/estate/certificates` | Certificates, soonest end first | Organization permission `scan:read` |  |
| GET | `/estate/evidence` | Findings and scans by standard | Organization permission `scan:read` |  |
| GET | `/estate/items` | The inventory, with filters | Organization permission `scan:read` | `kind` `rule` `search` `severity` `gone` `offset` `limit` |
| DELETE | `/estate/work/{rule}` | Take it out of the plan | Organization permission `scan:run` |  |
| PATCH | `/estate/work/{rule}` | Plan the repair of a kind of finding, or accept the risk | Organization permission `scan:run` | `status`? `owner_email`? `due_on`? `clear_due`? `note`? `accept_reason`? `accept_until`? |
| POST | `/estate/work/{rule}/ticket/{kind}` | Make a ticket in Jira, ServiceNow or GitHub | Organization permission `integration:manage` |  |
| POST | `/export-cbom` | CBOM of a repository | Anyone. Token or `X-API-Key` raises the limit | `github_url` `github_token`? |
| POST | `/export-cbom-zip` | CBOM of a ZIP file | Anyone. Token or `X-API-Key` raises the limit | `file` |
| GET | `/health` | Is the service and its database up? | Anyone |  |
| GET | `/integrations` | Connected tools | Organization permission `integration:manage` |  |
| DELETE | `/integrations/{kind}` | Remove a tool and its token | Organization permission `integration:manage` |  |
| POST | `/integrations/{kind}` | Connect a tool | Organization permission `integration:manage` | `settings` `secret`? |
| POST | `/integrations/{kind}/test` | Send a test message | Organization permission `integration:manage` |  |
| POST | `/internal/monitor` | Called on a timer from outside, because the free server sleeps when nobody visits. | Timer with `X-Monitor-Key` |  |
| GET | `/inventory` | Every algorithm in the newest scan of each target, both to replace and acceptable. | Signed in |  |
| GET | `/notifications` | Alerts | Signed in |  |
| POST | `/notifications/read` | Mark alerts as read | Signed in |  |
| PATCH | `/org` | Rename the organization | Organization permission `admin:manage` | `name` |
| GET | `/org/api-keys` | List API keys | Organization permission `apikey:manage` |  |
| POST | `/org/api-keys` | Create an API key, shown once | Organization permission `apikey:manage` | `name` `expires_in_days`? |
| DELETE | `/org/api-keys/{key_id}` | Revoke an API key | Organization permission `apikey:manage` |  |
| GET | `/org/audit-log` | Security events | Organization permission `audit:read` | `limit` `before` `kind` `who` |
| GET | `/org/audit-log/export` | The newest 10,000 events, for your own records or log system. | Organization permission `audit:read` |  |
| POST | `/org/create` | Create an organization | Signed in | `name` |
| GET | `/org/invitations` | Invitations waiting for the signed-in user. | Signed in |  |
| POST | `/org/invitations/{invitation_id}/{decision}` | Answer an invitation: `accept` or `decline` | Signed in |  |
| POST | `/org/invite` | Create an invitation. Nobody joins, or shares scans, until they accept it. | Organization permission `member:invite` | `email` `role`? |
| GET | `/org/me` | Organization and members | Organization permission `org:read` |  |
| DELETE | `/org/member/{email}` | Remove a member. Anyone except the owner may remove themselves. | Organization permission `org:read` |  |
| PATCH | `/org/member/{email}` | Change a role | Organization permission `admin:manage` | `role` |
| GET | `/org/pending` | Invitations not answered yet | Organization permission `member:invite` |  |
| DELETE | `/org/pending/{invitation_id}` | Withdraw an invitation | Organization permission `member:invite` |  |
| GET | `/org/scans` | Scans of the organization | Organization permission `scan:read` | `limit` |
| DELETE | `/org/sso` | Remove company sign-in | Organization permission `sso:manage` |  |
| GET | `/org/sso` | Company sign-in settings, for the owner | Organization permission `sso:manage` |  |
| PATCH | `/org/sso` | Turn company sign-in on, or require it | Organization permission `sso:manage` | `enabled`? `required`? |
| POST | `/org/sso` | A changed connection is switched off until it is tried again. | Organization permission `sso:manage` | `issuer` `client_id` `client_secret`? `default_role`? |
| POST | `/org/sso/domains` | Add an e-mail domain | Organization permission `sso:manage` | `domain` |
| DELETE | `/org/sso/domains/{domain_id}` | Remove an e-mail domain | Organization permission `sso:manage` |  |
| POST | `/org/sso/domains/{domain_id}/verify` | Look for the DNS record | Organization permission `sso:manage` |  |
| GET | `/org/subscription` | Plan, limits and what is used | Organization permission `org:read` |  |
| POST | `/org/subscription/checkout` | Start paying for the organization. Off during the beta | Organization permission `billing:manage` |  |
| POST | `/org/subscription/portal` | Stripe's own page for cards, invoices and cancelling. Works also when nothing is on sale any more. | Organization permission `billing:manage` |  |
| POST | `/org/transfer` | Hand the organization to another member. The previous owner stays as an admin. | Organization permission `admin:manage` | `email` |
| GET | `/overview` | Numbers for the overview page | Signed in |  |
| GET | `/plan` | Migration tasks | Organization permission `scan:read` |  |
| POST | `/plan/from-scan/{scan_id}` | Add tasks for the findings of a scan | Organization permission `scan:run` | `algorithm` |
| DELETE | `/plan/{task_id}` | Delete a task | Organization permission `scan:run` |  |
| PATCH | `/plan/{task_id}` | Change a task | Organization permission `scan:run` | `status`? `owner_email`? `due_on`? `clear_due`? `note`? `accept_reason`? `accept_until`? |
| POST | `/public-scan-zip` | Scan an uploaded ZIP file | Anyone. Token or `X-API-Key` raises the limit | `file` |
| POST | `/rate` | Rate a scan | Anyone. Token or `X-API-Key` raises the limit | `scan_id`? `rating` `comment`? |
| GET | `/ratings/summary` | Average rating | Anyone |  |
| POST | `/refresh-plan` | Confirm the plan with Stripe after checkout, without waiting for the webhook. | Signed in | `session_id`? |
| GET | `/risk-report` | The risk report of the organization | Organization permission `scan:read` |  |
| POST | `/risk-report/mail` | Get the risk report by e-mail every week or month, or never | Organization permission `scan:read` | `every` |
| POST | `/scan` | Scan a directory on the server (self-hosted installs only). | Only on your own server, with `LOCAL_SCAN_ROOT` | `directory` |
| POST | `/scan-dependencies` | Flag quantum-vulnerable libraries in package manifests, plus a code scan. | Anyone. Token or `X-API-Key` raises the limit | `github_url` `github_token`? |
| POST | `/scan-github` | Scan a GitHub repository | Anyone. Token or `X-API-Key` raises the limit | `github_url` `github_token`? |
| GET | `/scans` | Saved scans | Signed in | `limit` `offset` `search` `kind` |
| DELETE | `/scans/{scan_id}` | Delete a saved scan | Signed in |  |
| GET | `/scans/{scan_id}` | One saved report | Signed in |  |
| GET | `/scans/{scan_id}/cbom` | CBOM of a saved scan | Signed in |  |
| GET | `/scans/{scan_id}/compare/{older_id}` | New, fixed and unchanged findings | Signed in |  |
| POST | `/scans/{scan_id}/email` | Send a summary to the signed-in person's own confirmed address, never to an address they type. | Signed in |  |
| POST | `/stripe-webhook` | Messages from Stripe, signature checked | Stripe |  |
| GET | `/support` | Own support requests, and shared ones for the owner and admins | Signed in |  |
| POST | `/support` | Send a support request | Signed in | `subject` `category`? `body` `share`? |
| GET | `/support/{ticket_id}` | A request with its answers | Signed in |  |
| POST | `/support/{ticket_id}/close` | Close a request | Signed in |  |
| POST | `/support/{ticket_id}/messages` | Writing again opens a closed request. | Signed in | `body` |
| POST | `/unified-risk` | Code, domain and agility together | Anyone. Token or `X-API-Key` raises the limit | `github_url` `github_token`? `domain`? |

A question mark after a field means that it is optional.
