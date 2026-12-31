# Installing the QuantumGuard Enterprise Collector

For the person who runs the network. About 20 minutes. Version 1.0.0-pilot.

## What it does

It runs on one computer inside your network and finds where cryptography is used: TLS and SSH services, certificates, cryptographic libraries and settings on its own computer, and, if you allow it, keys and certificates in AWS, Azure or Google Cloud.

**It never sends** private keys, passwords, file contents, user names or network traffic. It never signs in anywhere on your network, tries passwords or uses weaknesses.

**It does send** addresses and ports that answered, protocol versions and algorithm names, certificates' public details (which can include names and internal host names), file paths of certificates and keys, library versions, and identifiers of cloud keys.

While it looks for certificates, it opens files ending in .pem, .key, .crt and similar in the folders you list. A private key is recognized by its first line, wiped from memory, and only its path, type and whether every user can read it are reported.

## What you need

| | |
|---|---|
| Computer | Linux (x86-64 or ARM64), 64-bit Windows, or Docker. 1 CPU, 256 MB memory, 50 MB disk |
| Outgoing | HTTPS (443) to the service address. A proxy works through `HTTPS_PROXY`. Nothing needs to come in |
| Inside | TCP to the networks you want to scan |
| Permission | Written permission from whoever owns those networks. Tell your monitoring team the collector's address first, because a scan looks like a scan |

## Install

Check the files first: `sha256sum -c SHA256SUMS`. The installers also check, and install nothing if a file is damaged. The files are not signed by a code-signing certificate yet, so Windows SmartScreen may warn.

**Linux:** `sudo ./install.sh`. It runs as its own user without special rights, under systemd limits.

**Windows** (PowerShell as administrator): `.\install.ps1`. It runs as LOCAL SERVICE, started by a scheduled task.

**Docker:** the image holds only the program: no shell, no package manager.

    docker load -i quantumguard-collector-docker.tar
    mkdir quantumguard && sudo chown 10001 quantumguard
    docker run --rm -v $PWD/quantumguard:/etc/quantumguard quantumguard/collector init

## Settings: you decide, not the website

`/etc/quantumguard/collector.json`, or `C:\ProgramData\QuantumGuard\collector.json`. A new file allows nothing.

| Setting | Meaning | Default |
|---|---|---|
| `api` | Address of the service | |
| `allow_networks` | Networks that may be scanned. Private addresses only | none |
| `deny_networks` | Never touched, even inside an allowed network. Put fragile devices here: medical, industrial, old printers | none |
| `allow_computer`, `folders` | Look at this computer, in these folders | off |
| `allow_clouds`, `aws_regions` | `aws`, `azure`, `gcp`. Uses the provider's own tool, already signed in with a read-only account | none |
| `max_connections`, `max_per_second` | At most this many at once, and new ones each second | 32, 100 |
| `max_cpus`, `max_memory_mb` | Limits for the program | 1, 128 |
| `record_file` | Writes down every message that is sent, so you can check | off |
| `ca_file` | Your own certificate authority, for a private installation | |

The website can ask for less than this file allows, never for more. The collector checks every single connection against it. Loopback, link-local (including cloud metadata), multicast and public addresses are always refused.

## Look before you send

    quantumguard-collector preview network
    quantumguard-collector preview computer

This prints exactly what would be reported and sends nothing. It works before you enroll.

## Connect

On the website: Network, Collectors, Add collector. Then `quantumguard-collector enroll CODE`. The code works once, for 24 hours. Start the service as the installer says.

## Stop

| | Effect |
|---|---|
| Website: Stop every scan now | Every collector of your organization, within seconds |
| `quantumguard-collector stop` | This computer, within a second. Works without a connection. `resume` ends it |
| Stop the service | At once |
| Website: Revoke | It deletes its key and ends. It cannot return without a new code |

## How long it takes

A /24 network has 254 addresses. With 17 ports and 100 connections a second that is about 45 seconds, plus a moment for each service found. A /20, the largest single scan, takes about 12 minutes. Each TLS service sees around 12 short connections.

## How the connection is protected

- The collector makes its own key (ECDSA P-256). The key never leaves the computer.
- Every request is signed with it, over the time, a one-time number and the content. Changed, repeated or old requests are refused.
- TLS 1.2 or later, with hybrid post-quantum key exchange whenever the server supports it.
- **Mutual TLS** needs our gateway in front of the service, because hosts such as Render end TLS themselves. The website shows for each collector which of the two is in use.
- Certificates last 90 days and renew themselves after 60.

## What it cannot do yet

- It looks only at the computer it runs on. For more computers, install more collectors. There is no Active Directory or remote login.
- UDP is not covered: no QUIC, IPsec or DTLS. RDP, MySQL, SQL Server and LDAP with StartTLS are shown as open ports without details.
- It connects by address, so a web server with many names shows only its default certificate.
- SSH offers are read without completing the exchange. TLS post-quantum results come from a completed one.
- The Windows version was tested with Wine, not yet on Windows itself. The Azure and Google Cloud parts follow the documentation of their tools, and were not tried with a real account.

## Remove

`sudo ./install.sh --remove` or `.\install.ps1 -Remove`, then revoke and delete the collector on the website. Deleting it there also deletes what it found.
