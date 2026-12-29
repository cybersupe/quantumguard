# Demo script (about 7 minutes)

For an engineering lead or security buyer, once 4.0 is online. Open the site ten minutes early, because the free server can take a minute to wake up.

1. **Start with their domain.** Check one they own, with their agreement. Show whether our connection used post-quantum key exchange ("Verified") or the server only offers it.
2. **Open the demo.** Say that the company is a sample, and that the results are real scans of our outdated sample code.
3. **Overview, then one scan.** Open a finding: file, line, confidence, replacement.
4. **Compare.** Show what was fixed between two scans.
5. **Migration plan.** Show owner, date and uses left.
6. **Export.** PDF for a manager, CBOM for tools.
7. **Offer a pilot.** Agree on one repository and one domain, who gives permission, and what a good result is.

## Say

- It finds algorithm use by file and line in eight languages, and tests TLS for post-quantum key exchange.
- Code is deleted when the scan ends. We keep file names, line numbers and algorithms.
- It misses things. The first-try results on other people's test data are public in docs/ACCURACY.md.

## Do not say

- That a high score means quantum-safe, or that a report proves compliance.
- That we have certifications, an uptime promise, partners or customers that we do not have.
- That company sign-in was tried with a particular provider, or that there is SAML, SCIM, or a Jira or Slack integration.
- That a contractor rule already binds their company. Check the current state first.
