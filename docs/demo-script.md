# Demo script (about 5 minutes)

For an engineering lead or security buyer. Everything here works today. Practise once before the call: the free server can take a minute to wake up, so open the site ten minutes early.

1. **Start with their TLS.** Open TLS analyzer and enter a domain they own, with their agreement. Say what the result shows: whether the server accepts post-quantum key exchange.
2. **Show the sample.** Open the scanner and choose *Try the demo*. Say that it is our own outdated sample app, scanned by the real scanner.
3. **Open one finding.** Show the file, line, confidence and replacement.
4. **Export.** Show the PDF and the CycloneDX CBOM.
5. **Offer a pilot.** Scan one of their repositories with permission, then review the findings together.

## Say

- It finds algorithm use by file and line in 8 languages, and tests TLS for post-quantum key exchange.
- Code is deleted when the scan ends.
- It is a free beta, and it is open source.

## Do not say

- That it finds everything, or give an accuracy percentage. We have no independent test yet.
- That a high score means quantum-safe, or that a report proves NIST compliance.
- That we have certifications, an uptime promise, or customers we do not have.
- That there is a ready-made GitHub Marketplace action, Jira or Slack integration, or continuous monitoring.
