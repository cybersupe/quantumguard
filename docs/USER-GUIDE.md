# User guide

For version 4.0, which is not online yet.

## Your first scan

You do not need an account. Open **Scan**, then choose one:

- **Repository:** paste a GitHub address. For a private one, add a GitHub token that can only read that repository. We use it once and do not store it.
- **ZIP file:** up to 10 MB. Leave out `node_modules` and similar folders.
- **Domain:** for example `example.com`. We check its TLS connection. Only check domains you own or may test.

## Read the report

- **Severity** is how bad the problem is if it is real. **Confidence** is how sure we are that it is real.
- **Weak today** comes first. MD5, DES and old TLS versions can be attacked now.
- **For quantum** is next: RSA and elliptic curves, to replace by the end of 2030.
- **"This scan is not complete"** means that some files were not read, for example because they are larger than 1 MB. The report names them. The score then reads "at most", because reading them could only lower it.
- **The score** starts at 100 and drops with each finding. Use it to compare the same project over time, not to compare companies. 100 means that nothing matched. It does not prove that the code is safe.

Is a finding wrong? Add `# nosec` (or `// nosec`) to the end of that line, or list the file in `.quantumguardignore`. The report always says how many files were left out.

You can save a PDF, a CSV file or a CBOM.

## Work as a team

1. Create an account and confirm your e-mail address, or continue with Google. Then create an organization under **Team**.
2. Invite people. They see the invitation when they sign in with that address and it is confirmed.
3. Scans made for the organization belong to it. Whoever leaves loses access to them, and the API keys they made stop working. Choose roles: **viewers** read, **auditors** also read the security log, **members** scan and plan, **admins** manage people and keys, and the **owner** can do everything.

## Plan the move

Open a saved scan and choose to add its findings to the **migration plan**. Give each task an owner and a date. After the next scan, the plan shows how many uses are left. **Compare** shows what is new and what is fixed since an older scan. "Not compared" lists findings in files that one of the scans did not read.

## Watch what matters

Under **Assets**, add a domain or repository. To check it on a schedule, first prove that you control it: add the DNS record we show, or put the file we show in the repository. Then choose daily or weekly. **Alerts** tells you about new findings, weaker TLS and certificates that are about to expire.

## Use it in your build

An owner or admin creates a key under **Team**. Store it as a secret in your build system and call:

    curl -X POST https://quantumguard-api.onrender.com/scan-github -H "X-API-Key: $QUANTUMGUARD_KEY" -H "Content-Type: application/json" -d '{"github_url": "https://github.com/you/project"}'

## Your account

Under **Settings**: two-step sign-in, password, e-mail alerts, download of your data, and deletion of your account. Save the recovery codes when you turn on two-step sign-in. They are shown once.

## Help

Write to support@quantumguard.site. Do not send passwords, keys or source code. The first request after a quiet period can take about a minute, because the free server sleeps.
