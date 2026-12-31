# Integrations

Under Network, Integrations, for owners and admins. Tokens are stored encrypted and never shown again. If you change the address, you must enter the token again, so that a saved one cannot be sent elsewhere.

**Status: each one was tested against a stand-in that follows the product's documentation. None was tried with the product itself yet.** The first step with a customer is "Send a test".

| Tool | What happens | What to prepare |
|---|---|---|
| Splunk | Every new finding goes to the HTTP Event Collector, sourcetype `quantumguard:finding` | A HEC token, and an address reachable from the internet on port 443 |
| Microsoft Sentinel | Every new finding goes to a custom table through the Logs Ingestion API | An app registration with the role Monitoring Metrics Publisher on the data collection rule, a data collection endpoint and rule, and a table with the columns below |
| Webhook | Every new finding as JSON | An https address. Check the header `X-QuantumGuard-Signature`: `sha256=` and the HMAC-SHA256 of `time.body` with your secret, with the time from `X-QuantumGuard-Time` |
| Jira | A ticket when someone presses the button | An API token of an account that may create issues in the project |
| ServiceNow | An incident when someone presses the button | A user that may create incidents |
| GitHub | An issue when someone presses the button | A fine-grained token for one repository, with write access to issues |

Fields of an event: `type`, `organization`, `rule`, `title`, `severity`, `matters` (`now` or `quantum`), `detail`, `place`, `name`, `item_kind`, `link`, and `time` (for Sentinel `TimeGenerated`).

A finding is sent once. If it goes away and comes back, it is sent again. When the other side is down we try ten times over almost three days.

Your own programs can read everything through the API with a key from Team, API keys: `/estate`, `/estate/items`, `/estate/certificates`, `/estate/cbom` (CycloneDX 1.6). See API.md.

Company sign-in with Microsoft Entra ID or Okta uses OpenID Connect: Team, Company sign-in. It was tested with a local provider only.
