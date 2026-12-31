import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { Mail, SITE } from "../config.jsx";
import { API, call, when } from "../lib.js";
import { Field, Lifelines, Outcome, useAction } from "../ui.jsx";

const Page = ({ title, lead, children }) => <div className="page"><div className="wrap"><h1>{title}</h1>{lead && <p className="lead">{lead}</p>}{children}</div></div>;

const READY = [
  ["Code scanning", "GitHub repositories and ZIP files, in 8 languages. Findings by file and line with a confidence level."],
  ["Dependency check", "Package files for Python, Node.js, Java, Go, Rust and Ruby."],
  ["TLS and certificate check", "Protocol, cipher, certificate expiry, and whether a completed connection used post-quantum key exchange or the server only offers it."],
  ["Post-quantum readiness", "Finds ML-KEM, ML-DSA and SLH-DSA, and tells final versions from drafts such as Kyber."],
  ["Cryptographic inventory", "Every algorithm in your newest scans: what to replace, and what is fine."],
  ["CBOM export", "A cryptography bill of materials in CycloneDX 1.6."],
  ["Compare scans", "What is new, what is fixed and what is unchanged since any earlier scan."],
  ["Migration plan", "Tasks with owners and dates that follow the newest scan."],
  ["Accepted risks", "An owner or admin can accept a finding for now, with a reason and a date to look again."],
  ["Risk report", "What is weak, what quantum computers could break, what is late and what changed in 90 days. Print it or download it."],
  ["Scheduled checks and alerts", "Daily or weekly checks on assets you have proved you control."],
  ["Teams", "Organizations, five roles, invitations, API keys, and an audit log you can filter and download."],
  ["Company sign-in", "Colleagues use your own identity provider through OpenID Connect: Microsoft Entra ID, Okta, Google Workspace and others."],
  ["Support", "Ask us in the dashboard and read the answer there."],
];
const NOT_YET = ["Adding and removing people from your directory (SCIM)", "A GitHub app or Marketplace action (you can call the API from any pipeline today)", "Jira, Slack, ServiceNow or log system connections", "Scheduled checks of private repositories", "Keys inside cloud services, hardware modules or running systems", "A self-hosted package with support"];

export const Platform = () => (<Page title="One place to find, plan and watch" lead="QuantumGuard is a cybersecurity platform for one job: finding the cryptography you have to replace, and helping you replace it.">
  <div className="two ruled" style={{ marginTop: "2.5rem" }}>{READY.map(([name, text]) => <div key={name}><h3>{name}</h3><p>{text}</p></div>)}</div>
  <section style={{ marginTop: "4rem" }} className="split"><div><h2>Not available yet</h2><p className="quiet">We list these so you can judge the fit today.</p></div><ul>{NOT_YET.map((t) => <li key={t}>{t}</li>)}</ul></section>
  <div className="row" style={{ marginTop: "3rem" }}><Link className="btn" to="/demo">See the demo</Link><Link className="btn plain" to="/docs">Read the documentation</Link></div>
</Page>);

export const Solutions = () => (<Page title="Who uses it, and for what" lead="The same scan answers different questions for different people.">
  <h2 style={{ marginTop: "2.5rem" }}>By team</h2>
  <div className="three ruled"><div><h3>Security</h3><p>Build the first inventory of cryptography, rank what matters, and follow it down over time.</p></div><div><h3>Engineering</h3><p>See the exact file and line, what replaces it, and fail a build when a score drops below your limit.</p></div><div><h3>Risk and compliance</h3><p>Export a CBOM and findings as evidence for your own assessment. We do not certify compliance.</p></div></div>
  <h2 style={{ marginTop: "3.5rem" }}>By industry</h2>
  <p className="quiet">Start where data must stay secret for many years, because traffic recorded today could be read later.</p>
  <div className="two ruled"><div><h3>Financial services</h3><p>Payments and customer records depend on RSA and elliptic curves, in code and in connections to partners.</p></div><div><h3>Healthcare</h3><p>Health records stay sensitive for a lifetime, longer than today's key exchange is expected to last.</p></div><div><h3>Software companies</h3><p>Customers are starting to ask suppliers for a cryptographic inventory. A CBOM is one way to answer.</p></div><div><h3>Government suppliers</h3><p>US federal high value and high impact systems must move key exchange by the end of 2030 and signatures by the end of 2031. All others follow by 2035. The dates are in <a href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547</a>, and reach suppliers through contracts.</p></div></div>
  <p style={{ marginTop: "3rem" }}><Link className="btn" to="/contact">Talk about a pilot</Link></p>
</Page>);

export const Pricing = () => (<Page title="Free during the beta" lead="Every feature, no card. If we add paid plans, they will be optional and nobody is charged without choosing one.">
  <div className="scroll" style={{ marginTop: "2rem" }}><table className="table"><thead><tr><th>What you get</th><th>Without an account</th><th>With a free account</th></tr></thead><tbody>
    {[["Scans a day", "10", "100"], ["TLS checks", "Yes", "Yes, and saved"], ["PDF, CSV and CBOM", "Yes", "Yes"], ["Saved scans and comparison", "No", "For one year"], ["Team, plan, risk report and audit log", "No", "Yes"], ["Company sign-in", "No", "Yes"], ["Scheduled checks", "No", "Up to 25 assets"], ["API keys", "No", "Yes"], ["Support in the dashboard", "No", "Yes, without a promised reply time"], ["Uptime promise", "None during beta", "None during beta"]].map((r) => <tr key={r[0]}><td className="strong">{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td></tr>)}
  </tbody></table></div>
  <p style={{ marginTop: "2rem" }}><Link className="btn" to="/register">Create a free account</Link></p>
</Page>);

export const Resources = () => (<Page title="Post-quantum cryptography, explained" lead="What changes, what replaces it, and where to begin."><div className="prose">
  <h2>What is the problem?</h2><p>RSA, Diffie-Hellman and elliptic curves rely on math that ordinary computers cannot undo in a useful time. A large enough quantum computer could, using Shor's algorithm. No such machine exists today, and nobody can give a reliable date.</p>
  <h2>Why start now?</h2><p>Two reasons. Someone can record encrypted traffic today and read it later, which matters if the data must stay secret for ten years or more. And replacing cryptography takes years, because it is spread through code, libraries, certificates and devices.</p>
  <h2>What replaces the old algorithms?</h2></div>
  <div className="scroll"><table className="table"><thead><tr><th>You use</th><th>For</th><th>Move to</th><th>Standard</th></tr></thead><tbody>
    <tr><td>RSA, ECDH, X25519, Diffie-Hellman</td><td>Agreeing on keys</td><td>ML-KEM, often together with X25519 as X25519MLKEM768</td><td><a href="https://csrc.nist.gov/pubs/fips/203/final">FIPS 203</a></td></tr>
    <tr><td>RSA, ECDSA, Ed25519</td><td>Signatures</td><td>ML-DSA</td><td><a href="https://csrc.nist.gov/pubs/fips/204/final">FIPS 204</a></td></tr>
    <tr><td>Signatures that must last decades</td><td>Firmware, root keys</td><td>SLH-DSA</td><td><a href="https://csrc.nist.gov/pubs/fips/205/final">FIPS 205</a></td></tr>
    <tr><td>MD5, SHA-1</td><td>Hashes</td><td>SHA-256 or SHA3-256. This is a problem today, not a quantum one</td><td>FIPS 180-4, FIPS 202</td></tr>
    <tr><td>AES-256, SHA-256</td><td>Encryption, hashes</td><td>Keep them</td><td>FIPS 197, FIPS 180-4</td></tr></tbody></table></div>
  <div style={{ margin: "3rem 0" }}><Lifelines rows={[{ name: "RSA, ECDSA, ECDH", life: "replace_2030" }, { name: "Triple DES, RC4, MD5", life: "ended" }, { name: "SHA-1", life: "sha1" }, { name: "AES-256, SHA-256", life: "on" }, { name: "ML-KEM, ML-DSA, SLH-DSA", life: "on" }]} caption={<>From <a href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547</a> and related NIST guidance.</>} /></div>
  <div className="prose"><h2>A sensible order of work</h2><ol><li>List where you use cryptography. Start with systems that hold long-lived secrets.</li><li>Turn on hybrid key exchange (X25519MLKEM768) for TLS. Many servers and CDNs support it now.</li><li>Fix what is weak today: MD5, SHA-1, Triple DES, unchecked certificates.</li><li>Make algorithms a setting, so the next change is smaller.</li><li>Plan signatures and certificates. Certificate authorities are still preparing.</li></ol>
  <p><Link to="/app/scan">Start with a scan</Link></p></div></Page>);

const CI = `permissions: {contents: read}
steps:
  - uses: actions/checkout@v4
  - uses: cybersupe/quantumguard@main
    with:
      api-key: \${{ secrets.QG_KEY }}
      api-url: ${SITE.api}
      fail-on: weak`;
const ENDPOINTS = [["POST", "/scan-github", "Scan a public repository. Add github_token for a private one", "20 a minute"], ["POST", "/public-scan-zip", "Scan a ZIP file, up to 10 MB", "3 a minute"], ["POST", "/scan-dependencies", "Check package files as well as code", "10 a minute"], ["POST", "/analyze-tls", "Check a public domain", "10 a minute"], ["POST", "/check-agility", "Find hardcoded algorithm choices", "10 a minute"], ["POST", "/unified-risk", "Code, agility and TLS together", "5 a minute"], ["POST", "/export-cbom", "CycloneDX 1.6 CBOM for a repository", "10 a minute"], ["GET", "/scans, /scans/{id}, /inventory", "Your saved scans. Needs a signed-in session", ""], ["GET", "/health", "Service status", ""]];
export const Docs = () => (<Page title="Documentation"><div className="prose">
  <ul><li><Link to="#start">Getting started</Link></li><li><Link to="#score">How the score works</Link></li><li><Link to="#confidence">Confidence</Link></li><li><Link to="#limits">What it cannot see</Link></li><li><Link to="#assets">Assets and scheduled checks</Link></li><li><Link to="#risk">Risk report and accepted risks</Link></li><li><Link to="#sso">Company sign-in</Link></li><li><Link to="#api">API</Link></li><li><Link to="#ci">Use it in CI</Link></li></ul>
  <h2 id="start">Getting started</h2><ol><li><Link to="/app/scan">Scan</Link> a repository, ZIP file or domain. You do not need an account.</li><li><Link to="/register">Create an account</Link> to keep scans and compare them.</li><li>Create an organization on the Team page to share scans, plan the work and schedule checks.</li></ol>
  <h2 id="score">How the score works</h2><p>A code score starts at 100. For each algorithm in each file it loses 20 points if critical, 12 if high and 5 if medium. Five or more critical matches cap it at 40, and ten or more at 25. Low-confidence matches and library code do not count.</p><p>A high score means few rules matched. It is not proof that code is safe or ready for quantum computers.</p>
  <h2 id="confidence">Confidence</h2><p>Each finding is high, medium or low confidence. Low means test files, documentation, library code or a likely hybrid of X25519 with ML-KEM. Python, Java, JavaScript and TypeScript are parsed, and we follow constants, aliases and your own wrapper functions to the call. Other languages are matched line by line against known library calls.</p>
  <h2 id="limits">What it cannot see</h2><ul><li>Files larger than 1 MB, and lines longer than 50,000 characters. The report names every file it did not read, and shows the score as "at most".</li><li>Algorithms chosen while the program runs, for example from a setting. In Python, Java, JavaScript and TypeScript the report lists such calls so you can check them. In other languages it does not.</li><li>Cryptography inside compiled dependencies, cloud services or hardware.</li><li>Repositories over 40 MB compressed, or more than 5,000 files. Scans stop after 60 seconds and say so.</li></ul><p>To leave out files, add patterns to a <code>.quantumguardignore</code> file. The report always says how many files were left out.</p>
  <h2 id="assets">Assets and scheduled checks</h2><p>Add a domain or public repository on the Assets page, then prove you control it: add a DNS TXT record for a domain, or a small file for a repository. After that you can schedule daily or weekly checks. We alert you about new findings, TLS changes, and certificates with 30, 14, 7 or 3 days left. This is a scheduled check, not live monitoring of traffic.</p>
  <h2 id="risk">Risk report and accepted risks</h2><p>The Report page adds up the newest scan of each project and domain in your organization. A change over 90 days is shown only when both scans read the whole project with the same rules. To accept a risk, an owner or admin gives a reason and a review date of at most 12 months. When the date passes, everyone in the organization gets an alert.</p><p>You can also get the numbers by e-mail every week or month. Choose this on the Report page.</p>
  <h2 id="collectors">Scan inside your network</h2><p>A collector is a small program for Linux, Windows or Docker. You run it on a computer inside your network. It finds TLS and SSH services, certificates, cryptographic libraries and settings, and keys in AWS, Azure or Google Cloud. An owner or admin adds it under Network, Collectors, and gets a code that works once.</p><p>You stay in control. The settings file on your computer says which networks may be scanned, how fast, and what is never touched. This website cannot widen it. The collector only makes outgoing connections, signs every message, and never sends private keys, passwords, file contents or traffic. <code>quantumguard-collector preview network</code> shows what would be sent, without sending it.</p><p>To stop: press “Stop every scan now” on the website, or run <code>quantumguard-collector stop</code> on the computer. Both take effect within seconds.</p>
  <h2 id="readiness">How readiness is worked out</h2><p>The network score has three parts. 40 points for services without critical or high findings that matter today. 40 points for services with post-quantum key exchange: TLS counts only if the handshake was completed with us, and SSH if it offers ML-KEM. 20 points for certificates with a post-quantum key. Each part gives its share of the points. Parts with nothing to measure are left out.</p><p>It is our own measure. It covers only what collectors reached, and says nothing about compliance.</p>
  <h2 id="sso">Company sign-in</h2><p>The owner sets it up on the Team page. Prove your e-mail domain with a DNS record, enter the issuer address, client ID and secret from your identity provider, and turn it on. New colleagues join with the role you choose. Someone who already has an account signs in the old way once, to prove that it is theirs. You can then require company sign-in for your domains.</p><p>Your provider must send the e-mail address. Send the sign-in time (<code>auth_time</code>) as well, because sensitive steps need a recent sign-in.</p>
  <h2 id="api">API</h2><p>The address is <code>{SITE.api}</code>. Send an organization API key as <code>X-API-Key</code>, made on the Team page. Without a key you have 10 scans a day.</p></div>
  <div className="scroll"><table className="table"><thead><tr><th>Request</th><th>What it does</th><th>Limit</th></tr></thead><tbody>{ENDPOINTS.map(([m, p, d, l]) => <tr key={p}><td className="file">{m} {p}</td><td>{d}</td><td className="nowrap">{l}</td></tr>)}</tbody></table></div>
  <div className="prose"><h2 id="ci">Use it in GitHub Actions</h2><p>Store an API key as the repository secret <code>QG_KEY</code>, then add this to a job. It marks the lines in the pull request, writes a summary, and saves the scan for your organization. The files that Git tracks are sent to our service and deleted after the scan. Up to 10 MB packed.</p><p><code>fail-on</code> decides when the job fails: <code>weak</code> for what is broken today, <code>quantum</code> for RSA and elliptic curves too, or <code>never</code>. In another CI system, send a ZIP file to <code>/public-scan-zip</code>.</p><pre tabIndex={0}>{CI}</pre></div></Page>);

export const Academy = () => (<Page title="QuantumGuard Academy" lead={`Practical technology and security courses from ${SITE.brand}, in English and Telugu.`}>
  <div className="note warn"><p>The Academy is not open for enrolment yet. We are testing it. Leave your address and we will tell you when it opens.</p></div>
  <div className="three ruled" style={{ margin: "2.5rem 0" }}><div><h3>Learn by doing</h3><p>Short lessons with exercises and a quiz after each part.</p></div><div><h3>Two languages</h3><p>Courses are planned in English and Telugu.</p></div><div><h3>Kept separate</h3><p>Student accounts and data are kept apart from the QuantumGuard security platform.</p></div></div>
  <h2>Planned first courses</h2><ul><li>Cybersecurity basics: accounts, networks, common attacks and how to respond</li><li>Cryptography and the move to post-quantum standards</li><li>Python for security work</li></ul>
  <p className="quiet">A certificate of completion shows that you finished a course. It is not a degree or an accredited or government qualification.</p>
  <p><Link className="btn" to="/contact?topic=academy">Tell me when it opens</Link></p></Page>);

export const About = () => (<Page title={`About ${SITE.brand}`} lead={`${SITE.brand} is the brand of ${SITE.company}, a company in ${SITE.place}, founded in April 2026.`}>
  <div className="two ruled" style={{ marginTop: "2.5rem" }}><div><h3>QuantumGuard</h3><p>A platform that finds cryptography that needs replacing and helps teams move to post-quantum standards.</p></div><div><h3>QuantumGuard Academy</h3><p>Technology and security training in English and Telugu. In preparation.</p></div></div>
  <div className="prose"><h2>Founder</h2><p><strong>Pavansudheer Payyavula</strong> founded the company. He is a cybersecurity engineer with a background in cloud security, enterprise networks and DevSecOps, and holds a master's degree in cybersecurity from Auburn University and the AWS Certified Security Specialty.</p>
  <h2>How we work</h2><ul><li>We say what we found, how sure we are, and what we cannot see.</li><li>We do not advertise features that do not work yet.</li><li>The scanner is open source under the AGPL v3, so you can check what runs on your code.</li></ul><p><Link to="/contact">Get in touch</Link></p></div></Page>);

export const Careers = () => (<Page title="Careers" lead="We are a small, early company. Roles are remote, and we welcome people at the start of their career.">
  <div className="prose"><h2>How to apply</h2><p>Write to <Mail to="careers" /> with your CV, the kind of work you want to do, and a link to something you have made. We are interested in full-stack development, security research, and people who enjoy talking with customers.</p><h2>What to expect</h2><ul><li>There is never a fee to apply or to be hired.</li><li>The type of contract, hours and pay are agreed in writing before you start.</li><li>We only use the address above. If someone else offers you a job here, ask us first.</li></ul></div></Page>);

export function Contact() {
  const [query] = useSearchParams();
  const topic = ["demo", "sales", "support", "academy"].includes(query.get("topic")) ? query.get("topic") : "demo";
  const [form, setForm] = useState({ topic, name: "", email: "", company: "", message: "", website: "" });
  const act = useAction();
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  return (<Page title="Request a demo or contact us" lead="Tell us what you want to do. We reply by e-mail."><div className="split">
    {act.done ? <Outcome of={act} /> : <form onSubmit={(e) => { e.preventDefault(); act.run(() => call("/contact", { method: "POST", body: form })); }}>
      <Field label="What is it about?">{(id) => <select id={id} value={form.topic} onChange={set("topic")}><option value="demo">A demo</option><option value="sales">A pilot or a larger team</option><option value="support">Help with QuantumGuard</option><option value="academy">QuantumGuard Academy</option></select>}</Field>
      <Field label="Name" value={form.name} onChange={set("name")} required maxLength={100} autoComplete="name" />
      <Field label="E-mail" type="email" value={form.email} onChange={set("email")} required maxLength={254} autoComplete="email" />
      <Field label="Company (optional)" value={form.company} onChange={set("company")} maxLength={150} autoComplete="organization" />
      <Field label="Message (optional)" hint="Please do not include passwords, keys or customer data.">{(id) => <textarea id={id} value={form.message} onChange={set("message")} maxLength={3000} />}</Field>
      <div className="trap" aria-hidden="true"><label>Leave this empty<input tabIndex={-1} autoComplete="off" value={form.website} onChange={set("website")} /></label></div>
      <Outcome of={act} /><button className="btn" disabled={act.busy}>{act.busy ? "Sending" : "Send"}</button><p className="hint">We use this only to answer you. See the <Link to="/privacy">privacy policy</Link>.</p></form>}
    <div><h2>Other ways to reach us</h2><p>Help: sign in and open <Link to="/app/support">Support</Link>, or write to <Mail to="support" />.</p><p>Is something down? See the <Link to="/status">service status</Link>.</p><p>Security reports: <Mail to="security" />. Please read <Link to="/security#report">how to report</Link> first.</p><p>You can try the <Link to="/demo">demo</Link> right away, without an account.</p></div></div></Page>);
}

export const Security = () => (<Page title="Security" lead="What we do to protect your code and account, and what we have not done yet."><div className="prose">
  <h2>What happens to your code</h2><ol><li>Your browser sends us a repository address or a ZIP file over HTTPS.</li><li>We unpack the code into a private temporary folder. It is read, never run.</li><li>The folder is deleted when the scan ends, even after an error.</li><li>If you are signed in, we save the report: file names, line numbers, algorithms and scores. We do not save lines of your code.</li></ol><p>A GitHub token you enter is used for that one request. It is not stored, and it is removed from our logs.</p>
  <h2>Protection in the product</h2><ul><li>Passwords are stored only as salted hashes. Two-step sign-in is available.</li><li>Sessions are kept on the server and end after one hour without use, after 24 hours at most, or at once when you sign out. The browser holds them in a cookie that page scripts cannot read.</li><li>Changing your password ends every other session. Sensitive steps ask again for your password, and for a code if two-step sign-in is on.</li><li>A Google account opens an existing password account only after that password has been given once.</li><li>Every request checks your role and organization. The database checks it a second time and shows a request only that organization's rows. Automated tests try to read another organization's data on each change.</li><li>API keys are stored as hashes, expire, and can be revoked.</li><li>Security events go to a log that the app cannot edit or delete.</li><li>The scanner cannot be used to reach private networks.</li><li>Archives are limited in size and checked for unsafe paths.</li></ul>
  <h2>Where it runs</h2><p>The website is on Vercel. The API and database are on Render in the United States. Google sign-in uses Google Firebase, and e-mail goes through Zoho.</p>
  <h2>Not done yet</h2><ul><li>We have no independent security certification or outside penetration test.</li><li>We have tried company sign-in with our own test server, not yet with each provider.</li><li>There is no uptime promise during the beta.</li></ul>
  <h2 id="report">Report a vulnerability</h2><p>Write to <Mail to="security" /> with the steps to repeat it. Please do not include other people's data, and give us time to fix it before you publish. We aim to answer within five working days.</p><p>Test only with your own account and data. Do not run denial-of-service tests or try to trick our staff or users. We will not take legal action over research done in good faith within these limits.</p></div></Page>);

export const Privacy = () => (<Page title="Privacy policy" lead={`Draft of December 29, 2026, for ${SITE.company}, ${SITE.place}, USA. It applies to ${SITE.hosts.join(" and ")}.`}><div className="prose">
  <h2>What we collect</h2></div><div className="scroll"><table className="table"><thead><tr><th>Information</th><th>Why</th><th>How long</th></tr></thead><tbody>
    <tr><td>E-mail address, name, hashed password</td><td>Your account</td><td>Until you delete it</td></tr>
    <tr><td>Scan reports: target, score, file names, line numbers, algorithms</td><td>To show, compare and share your scans</td><td>One year, or until you delete them</td></tr>
    <tr><td>Your source code</td><td>To scan it</td><td>Only during the scan. Never saved</td></tr>
    <tr><td>Assets, plan tasks and notes you enter</td><td>To run checks and track work</td><td>Until you delete them</td></tr>
    <tr><td>Signed-in devices: IP address, browser name, times</td><td>So that you can see them and sign them out</td><td>30 days after the session ends</td></tr>
    <tr><td>IP address, security events</td><td>To limit abuse and investigate incidents</td><td>The security log is kept after an account is deleted, without your e-mail address</td></tr>
    <tr><td>Support requests and answers</td><td>To help you</td><td>Until you delete your account</td></tr>
    <tr><td>Contact requests</td><td>To answer you</td><td>Until the request is closed and no longer needed</td></tr></tbody></table></div>
  <div className="prose"><h2>What we do not do</h2><ul><li>We do not sell your data or use it for advertising.</li><li>We do not use your code to train AI models.</li><li>We have no advertising or analytics trackers.</li></ul>
  <h2>Companies that process data for us</h2><ul><li>Render: runs the API and database</li><li>Vercel: hosts the website</li><li>Google Firebase: Google sign-in</li><li>Zoho: sends and receives e-mail</li><li>Stripe: payments, if paid plans are ever turned on</li><li>Cloudflare or Google DNS: looks up the DNS record when you verify a domain</li></ul>
  <h2>Storage in your browser</h2><p>Your sign-in session is kept in one necessary cookie, which ends after 24 hours at most. Page scripts cannot read it. Your browser's local storage holds only a note that you have signed in, without any secret. We set no advertising cookies. Google sets its own cookies if you sign in with Google.</p>
  <h2>Your choices</h2><p>In Settings you can download your data and delete your account. You can also write to <Mail to="privacy" /> to see, correct or delete your data. Depending on where you live you may have more rights, including complaining to a data protection authority.</p>
  <h2>Where data is kept</h2><p>In the United States. If you use QuantumGuard from another country, your data is sent there.</p>
  <h2>Children</h2><p>QuantumGuard is for people who are 18 or older, or who use it through work.</p></div></Page>);

export const Terms = () => (<Page title="Terms of service" lead={`Draft of December 28, 2026. By using QuantumGuard you agree to these terms with ${SITE.company}.`}><div className="prose">
  <h2>The service</h2><p>QuantumGuard looks for risky cryptography in code and TLS settings. It is a beta: features can change, and it may be unavailable at times.</p>
  <h2>Results are guidance</h2><p>Scans match known patterns. They miss some problems and report some that are not real. A result is not a security audit, a compliance assessment or a NIST certification. Have a qualified person review findings before you act on them.</p>
  <h2>What you may scan</h2><p>Only what you own or have permission to test. The <Link to="/acceptable-use">acceptable use policy</Link> is part of these terms.</p>
  <h2>Your content</h2><p>Your code and data stay yours. You allow us to process them only to provide the service.</p>
  <h2>Open source</h2><p>The software is available under the GNU AGPL v3. The QuantumGuard and {SITE.brand} names and logos are not covered by that license.</p>
  <h2>Price</h2><p>The beta is free. If paid plans start, they are optional, and you will see the price before you agree.</p>
  <h2>Ending your use</h2><p>You can delete your account at any time. We may suspend accounts that break these terms or put others at risk.</p>
  <h2>No warranty, limited liability</h2><p>The service is provided "as is", without warranties of any kind, to the extent the law allows. Our total liability for all claims is limited to the greater of what you paid us in the past 12 months or 100 US dollars.</p>
  <h2>Law</h2><p>The laws of the State of Alabama, USA, apply.</p><h2>Contact</h2><p><Mail to="legal" /></p></div></Page>);

export const AcceptableUse = () => (<Page title="Acceptable use and authorized scanning"><div className="prose">
  <h2>You may scan</h2><ul><li>Code and domains that you or your employer own or run.</li><li>Code and domains whose owner gave you permission.</li><li>Public open-source repositories, for reading and learning. The scanner only reads files that anyone can download.</li></ul>
  <h2>You may not</h2><ul><li>Check a domain to prepare an attack on it, or against its owner's wishes.</li><li>Use a finding to break into a system or pressure its owner.</li><li>Get around limits with many accounts, or overload the service.</li><li>Upload malware or files made to break the scanner.</li><li>Present a report as a certification or as our approval of a product.</li></ul>
  <h2>How we enforce permission</h2><p>A TLS check makes a few ordinary connections, like a browser does. Scheduled checks need proof that you control the asset. We keep a log of scans by signed-in users, and we suspend accounts that are misused.</p>
  <h2>Report misuse</h2><p>If someone is using QuantumGuard against your systems, write to <Mail to="security" />.</p></div></Page>);

/* Measured by the visitor's own browser, now. We keep no history yet, so none is shown. */
export function Status() {
  const [s, setS] = useState({ busy: true });
  const look = useCallback(async () => {
    setS({ busy: true });
    const start = performance.now();
    try {
      if (!API) throw new Error();
      const r = await fetch(`${API}/health`, { cache: "no-store", signal: AbortSignal.timeout(90000) }), body = await r.json();
      setS({ api: true, db: r.ok && body.db === "postgresql", ms: Math.round(performance.now() - start), at: new Date() });
    } catch { setS({ api: false, db: null, at: new Date() }); }
  }, []);
  useEffect(() => { look(); }, [look]);
  const row = (name, ok, text) => <tr><td className="strong">{name}</td><td>{s.busy ? "Checking" : <span className={`tag ${ok ? "teal" : ok === null ? "" : "red"}`}>{ok ? "Working" : ok === null ? "Unknown" : "Not working"}</span>}</td><td>{s.busy ? "" : text}</td></tr>;
  return (<Page title="Service status" lead="Checked from your browser just now."><div role="status"><table className="table" style={{ maxWidth: 720, marginTop: "2rem" }}><thead><tr><th>Part</th><th>Now</th><th>Details</th></tr></thead><tbody>
    {row("Website", true, "You are reading it")}{row("Scanning service", s.api, s.api ? `Answered in ${s.ms.toLocaleString()} ms` : "No answer")}{row("Accounts and saved scans", s.db, s.db ? "The database answers" : s.api ? "The database does not answer" : "")}</tbody></table></div>
    <p className="quiet" style={{ marginTop: "1rem" }}>{s.busy ? "This can take a minute if the service was asleep." : `Checked ${when(s.at)}.`}</p><p><button className="btn plain" disabled={s.busy} onClick={look}>Check again</button></p>
    <p className="quiet">We do not record uptime yet, so we show no history. There is no uptime promise during the beta.</p></Page>);
}

export const NotFound = () => <Page title="There is no page here" lead="The address may be old or mistyped."><Link className="btn" to="/">Go to the home page</Link></Page>;
