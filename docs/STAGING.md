# Staging

A second copy of the service for trying a release. It follows every production rule, and refuses to start if it could touch production. **It does not exist yet.** Everything fits in free plans, but creating it is the founder's decision.

## What the code enforces

With `ENVIRONMENT=staging` the server does not start when: there is no PostgreSQL database; `CORS_ORIGINS` or `FRONTEND_URL` is missing, is not `https://`, or names the production site; a live Stripe key or Zoho token is present; the signing key is weak. The first server to use a database marks it with its environment, so staging also refuses the production database, and the reverse.

Cookies, headers, limits, tenant separation and the Content Security Policy come from the same code as production. The policy is built in `dashboard/vercel.mjs` and allows only the API that this build was made for. A Vercel preview without `VITE_API_URL` has no API at all, instead of quietly using production's.

## Set it up

1. **Database:** a new Neon project, not a branch of the live one, so that no customer data is copied.
2. **API on Render,** a second free web service from the branch:

   | Name | Value |
   |---|---|
   | `ENVIRONMENT` | `staging` |
   | `DATABASE_URL` | The new project's address, pooling off |
   | `JWT_SECRET_KEY` | A new random value, not production's |
   | `CORS_ORIGINS`, `FRONTEND_URL` | `https://staging.quantumguard.site` |
   | `FIREBASE_PROJECT_ID` | A second Firebase project |

   Add the custom domain `api-staging.quantumguard.site`.
3. **Site:** a second Cloudflare Pages project with `PRODUCTION_BRANCH=staging`, see CLOUDFLARE.md, or Vercel for the branch only. Set `VITE_API_URL=https://api-staging.quantumguard.site`, `VITE_STAGE=staging`, `VITE_FIREBASE_PROJECT`, `VITE_FIREBASE_KEY`, `VITE_FIREBASE_APP`. Domain `staging.quantumguard.site`.
4. **Check it:**

       python ops/check_deployment.py https://staging.quantumguard.site https://api-staging.quantumguard.site staging

Both addresses must be under `quantumguard.site`. Browsers do not send the session cookie between a `vercel.app` and an `onrender.com` address.

Never copy live customer data to staging.
