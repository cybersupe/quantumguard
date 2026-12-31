# QuantumGuard Enterprise: audit, design and limits

Branch `v4/enterprise`, December 31, 2026. Built on version 4. Not merged, not deployed.

## What existed, and what was added

| Asked for | Before | Now | What is missing |
|---|---|---|---|
| Internal network, IP ranges | Missing | **Built** | Names behind one address, UDP |
| Windows and Linux computers | Missing | **Built** | Windows tested with Wine only. One collector for each computer |
| TLS and certificates | Public domains | **Built** for internal ones too | |
| Source code, dependencies | Working | Reused | Go, Rust, C and C++ by simple rules |
| AWS | Missing | **Built**, tested with Amazon's tool against a simulator | A real account |
| Azure, Google Cloud | Missing | **Written, not tested** | A real account |
| CBOM | Source code | **Built** for the network too, checked against the official schema | |
| Quantum detection, planning | Source code | **Built** for the network too | |
| Scheduled scans | Public assets | **Built** for collectors | |
| Collector: signed connection, scope, stop, revoke, limits | Missing | **Built** | mTLS needs a host for the gateway. No automatic updates, no code signing |
| Dashboard, evidence, executive report | Source code | **Built** | |
| Separate customers, roles, two-step, audit log, API keys | Working | Extended to the new tables, tested with attacks | |
| Entra ID, Okta | OpenID Connect, tested locally | Reused | A real tenant. No SAML or SCIM |
| Encryption at rest | Secrets sealed. The rest depends on the database host | Unchanged | Choose a host that encrypts, such as Neon |
| Backup and recovery | Script with a restore test | New tables are covered | Automatic backups need the hosting decision |
| Retention | Scans 365 days | **Built** for the network: `ESTATE_RETENTION_DAYS`, history 3 years | |
| Splunk, Sentinel, ServiceNow, Jira, GitHub | GitHub action | **Built**, tested with stand-ins | The real products |
| Standards | NIST SP 800-53 for code | **Built**: FIPS 203 to 205, IR 8547, CSF 2.0, ISO 27001, PCI DSS, SOC 2 | A check by someone who audits these |

## Design

    Customer's network                         Service
    collector ──outgoing HTTPS, signed──▶ [gateway, mTLS] ──▶ API ──▶ PostgreSQL, one tenant role
       │  allow list, limits, stop file                       │
       ▼                                                      └──▶ Splunk, Sentinel, webhook
    servers, own computer, cloud tools

- **The customer's file has the last word.** A taken-over service could at most start scans of networks that the customer already allowed.
- **Facts from collectors are not trusted.** Unknown kinds and fields, addresses outside the scan, long text and anything that looks like a private key are refused. Text is shown as text.
- **Collectors see nothing.** Their signature opens only `/collector/*`, and within their own organization.
- **Collector:** Go standard library only, no other parts. The same source gives the same files (`sh collector/build.sh --docker`).

## mTLS

`collector/cmd/gateway` ends TLS, asks for the collector's certificate, and passes on only the four collector addresses. Set in the API: `COLLECTOR_GATEWAY_SECRET` (32 or more characters), `COLLECTOR_REQUIRE_MTLS=true`, `COLLECTOR_URL`. It needs a small server with a public address. Until then collectors use signed requests over normal TLS, and the website says so.

## Known limits

- Up to 20 collectors, 50,000 items and 4,096 addresses a scan. With 20,000 items the overview took 0.6 seconds on a test machine; the CBOM 2.4.
- Collectors ask for work every 20 seconds, which keeps a database that charges by the hour awake. `COLLECTOR_POLL_SECONDS` changes it.
- Service names, paths and certificate names are personal or sensitive in some companies. The data processing agreement must name them.

## Going back

The change adds tables and one column and alters nothing else. Version 4 without it ignores them. To remove: revoke collectors, go back to `v4/platform-ready`. The tables can stay.
