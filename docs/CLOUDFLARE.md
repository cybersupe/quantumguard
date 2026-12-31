# Hosting the site at Cloudflare Pages

Prepared December 31, 2026. **Not done yet.** For version 4. Version 3 stays at Vercel until version 4 is released.

**Why.** Vercel's free plan is for personal, non-commercial use only. QuantumGuard is going to be sold. Vercel's paid plan would do; Cloudflare Pages costs nothing for a site like this. Cloudflare describes its free plan as meant for personal or hobby projects that are not business-critical. We found no rule against commercial use, but could not open the full agreement: **the founder reads it at cloudflare.com/terms before the switch.** The API stays at Render.

## What is ready

A build at Cloudflare also writes `_headers`, `_redirects` and `404.html` from the same rules as `vercel.mjs`, so both hosts behave the same. Unknown addresses now answer with status 404. Tested with Cloudflare's own local server: 227 journeys (back, refresh, direct links, sign-in, tabs) without a problem.

Differences: sending a retired domain on needs a **Bulk Redirect** in the dashboard (the build stops if `RETIRED_SITES` is set). Branches other than `main` are previews without an API. For staging in a project of its own, set `PRODUCTION_BRANCH=staging`.

## Set it up beside Vercel

1. Workers & Pages, Create, Pages, connect the GitHub repository. Production branch `main`. Do this only after version 4 is on `main`; before that, use a separate staging project.
2. Root directory `dashboard`, build command `npm run build`, output `build`. Environment: `NODE_VERSION=24`, and the `VITE_` values for the domain if they are not the present ones.
3. Open the `pages.dev` address. Pages and redirects work there. Signing in does not: the site and the API must share a domain.

## Switch. Needs approval, changes public DNS

1. Note the present DNS records of the site. Lower their lifetime to 5 minutes a day before.
2. Pages project, Custom domains: add the site's name. For a name without a subdomain, such as `quantumguard.site`, Cloudflare must manage the domain's DNS. Copy **all** records first, above all mail (MX, SPF, DKIM) and `api`. The `api` record stays "DNS only".
3. `python ops/check_deployment.py https://quantumguard.site https://api.quantumguard.site production`
4. Leave the Vercel project in place for a month.

**Going back:** point the site's record at Vercel again.
