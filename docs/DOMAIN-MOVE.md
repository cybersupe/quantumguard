# Moving to a new domain

Written December 29, 2026. The founder chooses and buys the domain. **Nothing here has been done on the live service.** All three steps were tested on a test machine with a made-up domain: one build and one database served two addresses at once.

The move is for version 4. Version 3 stays at `quantumguard.site` as it is.

## The names

MANGSRI Technologies is the company brand and QuantumGuard is its product, so with `example.com`:

| Address | What | Where it runs |
|---|---|---|
| `example.com` | MANGSRI Technologies | Cloudflare Pages |
| `example.com/it-services` | IT Services: a page of the company site. `services.example.com` leads to it | Cloudflare Pages |
| `quantumguard.example.com` | QuantumGuard | Cloudflare Pages, see CLOUDFLARE.md |
| `api.example.com` | QuantumGuard API | Render |
| `academy.example.com` | QuantumGuard Academy, when it opens | To be decided |
| `staging.example.com`, `api-staging.example.com` | Trying a release, see STAGING.md | Cloudflare Pages, Render |

The site and its API must be under the same domain. Browsers send the sign-in cookie only then.

Before you buy: check the renewal price, not only the first year. Choose an ending that people know. Turn on automatic renewal, two-step sign-in and transfer lock at the registrar. Search for companies with the same name.

## The steps

This prints every value for each step:

    python ops/domain_plan.py example.com                 # 1. beside the old one
    python ops/domain_plan.py example.com --step switch   # 2. the new one is the main address
    python ops/domain_plan.py example.com --step retire   # 3. the old one leads to the new one

**1. Beside.** Add the names at Vercel, Render and Cloudflare, and the DNS records they show. Set the printed values. Add the site to Firebase's authorized domains, or Google sign-in fails there. Both addresses now work with the same accounts and data. Set up Zoho for the new domain and create the addresses.

**2. Switch.** After a few days without trouble. E-mails now come from the new domain and lead to it.

**3. Retire.** After at least a month. The old address sends people to the same page on the new one. Keep paying for the old domain for a year or longer: whoever buys it later could pose as you.

After each step run the check it prints, then the list below. **To go back**, put the former values back and deploy again. No step changes the database.

## Check after steps 1 and 2, at both addresses

- [ ] Sign in with a password and with Google
- [ ] A saved scan from before is there
- [ ] Register, confirm and reset with a new address. The messages arrive, not in spam
- [ ] Invite someone; accept
- [ ] Company sign-in, if a customer uses it
- [ ] `/robots.txt` and the page source name the main address

## What people notice

- They sign in again at the new address. Their password manager may not fill in the password there, so tell them before.
- Customers with company sign-in must add a second redirect address at their provider **before** step 2. The Team page shows it.
- Badges, build scripts and links that name the old API keep working while its address exists.

## E-mail

Zoho shows the DNS records for the new domain: MX, SPF and DKIM. A domain may have only one SPF record; combine them if there is one. Start DMARC with `p=none` and a reporting address, read the reports for two weeks, then use `p=quarantine`. Then send a test:

    python ops/send_test_mail.py you@another-provider.com

Test Gmail and Outlook. Keep the old mailboxes and forward them, because people have old addresses.

## Other places that name the old domain

GitHub repository description and README, the default of `api-url` in `action.yml`, Jotform and Instagram texts, search consoles, and the MANGSRI site's links to QuantumGuard.
