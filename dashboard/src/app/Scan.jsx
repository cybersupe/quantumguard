import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router";
import { call, download, onSignedIn, plural } from "../lib.js";
import { Busy, Field, Outcome, useAction, useMe } from "../ui.jsx";
import { CodeReport, Coverage, TlsReport } from "./Report.jsx";

const KINDS = [["repository", "Repository"], ["zip", "ZIP file"], ["domain", "Domain"], ["dependencies", "Dependencies"], ["agility", "Hardcoded choices"]];
const ABOUT = {
  repository: "Finds risky cryptography in a GitHub repository.", zip: "Upload source code as a ZIP file, up to 10 MB.", domain: "Checks a website's TLS settings, certificate and post-quantum key exchange.",
  dependencies: "Checks package files such as requirements.txt and package.json for libraries built on old algorithms.", agility: "Finds algorithm choices written into the code, which make later changes harder. Python, JavaScript, TypeScript and Java.",
};

/* Results that are not saved to an account stay in this tab's memory, so that Back can show them again.
   They are never written to disk, and signing out clears them. */
const results = new Map();
onSignedIn((on) => { if (!on) results.clear(); });

/* Each tool is its own page: going Back to another one starts it fresh and stops a scan that was running. */
export default function Scan() { const { key } = useLocation(); return <Tool key={key} at={key} />; }

function Tool({ at }) {
  const [query, setQuery] = useSearchParams(), before = results.get(at);
  const kind = KINDS.some(([k]) => k === query.get("check")) ? query.get("check") : "repository";
  const [target, setTarget] = useState(before?.target || query.get("target") || ""), [token, setToken] = useState(""), [file, setFile] = useState(null);
  const [allowed, setAllowed] = useState(false), [result, setResult] = useState(before?.result || null), [seconds, setSeconds] = useState(0);
  const act = useAction(), go = useNavigate(), { me } = useMe(), stop = useRef(null);
  useEffect(() => { if (!act.busy) return undefined; const from = Date.now(); setSeconds(0); const t = setInterval(() => setSeconds(Math.round((Date.now() - from) / 1000)), 1000); return () => clearInterval(t); }, [act.busy]);
  useEffect(() => () => stop.current?.abort(), []);
  const pick = (k) => { if (k !== kind) setQuery({ check: k }); };

  const run = (e) => {
    e.preventDefault(); setResult(null); stop.current = new AbortController();
    const signal = stop.current.signal, repo = { github_url: /^https?:/.test(target) ? target.trim() : `https://github.com/${target.trim().replace(/^github\.com\//, "")}`, ...(token && { github_token: token.trim() }) };
    act.run(async () => {
      let body;
      if (kind === "zip") { const form = new FormData(); form.append("file", file); body = await call("/public-scan-zip", { method: "POST", form, signal }); }
      else body = await call({ repository: "/scan-github", domain: "/analyze-tls", dependencies: "/scan-dependencies", agility: "/check-agility" }[kind], { method: "POST", signal, body: kind === "domain" ? { domain: target } : repo });
      if (body.scan_id) go(`/app/scans/${body.scan_id}`); else { const made = { kind, body, repo: { github_url: repo.github_url } }; results.set(at, { target, result: made }); if (results.size > 10) results.delete(results.keys().next().value); setResult({ kind, body, repo }); }
      return {};
    });
  };
  return (<>
    <div className="head"><h1>New scan</h1><p className="quiet">{me ? "Saved to your account when it finishes." : <>You can scan without an account. <Link to="/register">Create one</Link> to keep and compare results.</>}</p></div>
    <div className="tabs" role="tablist">{KINDS.map(([k, label]) => <button key={k} role="tab" aria-selected={k === kind} onClick={() => pick(k)}>{label}</button>)}</div>
    <form onSubmit={run} style={{ maxWidth: 620 }}><p>{ABOUT[kind]}</p>
      {kind === "zip" ? <Field label="ZIP file">{(id) => <input id={id} type="file" accept=".zip" required onChange={(e) => setFile(e.target.files[0])} />}</Field>
        : <Field label={kind === "domain" ? "Domain" : "GitHub repository"} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={kind === "domain" ? "example.com" : "owner/name or https://github.com/owner/name"} required autoComplete="off" spellCheck={false} />}
      {!["zip", "domain"].includes(kind) && <details className="field"><summary style={{ cursor: "pointer" }}>This is a private repository</summary><div style={{ marginTop: ".8rem" }}><Field label="GitHub token with read access" type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" hint="Used for this one scan. We do not store it." /></div></details>}
      <label className="check field"><input type="checkbox" checked={allowed} onChange={(e) => setAllowed(e.target.checked)} required /><span>I own this, have permission to test it, or it is public open source. <Link to="/acceptable-use">What may I scan?</Link></span></label>
      {!act.busy && <button className="btn">Start scan</button>}</form>
    {act.busy && <div style={{ maxWidth: 620 }}><Busy>Scanning, {plural(seconds, "second")} so far. Most scans take under a minute, and longer if the service was asleep. Results appear when the scan ends.</Busy><button className="btn plain slim" onClick={() => stop.current.abort()}>Cancel</button></div>}
    <div style={{ marginTop: "1.25rem", maxWidth: 620 }}><Outcome of={act} /></div>
    {result && <Result {...result} />}
  </>);
}

function Result({ kind, body, repo }) {
  const act = useAction();
  if (kind === "domain") return <section><h2>{body.domain}</h2><TlsReport score={body.tls_score} report={body} /></section>;
  if (kind === "dependencies") {
    const found = body.dependency_scan.findings;
    return (<section><h2>{body.repo}</h2><p>{found.length ? `${plural(found.length, "library", "libraries")} to look at.` : "No library on our list was found. Libraries we do not know are not reported."}</p>
      <Coverage of={{ complete: !body.dependency_scan.manifests_not_read?.length, skipped: body.dependency_scan.manifests_not_read, skipped_count: body.dependency_scan.manifests_not_read?.length }} />
      {found.length > 0 && <table className="table stackable"><thead><tr><th>Library</th><th>Version</th><th>File</th><th>Why</th><th>Replace with</th></tr></thead><tbody>{found.map((f, i) => <tr key={i}><td data-label="Library" className="strong">{f.display_name || f.package}</td><td data-label="Version">{f.detected_version || "Any"}</td><td data-label="File" className="file">{f.file}</td><td data-label="Why">{f.reason}</td><td data-label="Replace with">{f.replacement}</td></tr>)}</tbody></table>}</section>);
  }
  if (kind === "agility") return (<section><h2>{body.repo}</h2><p>{plural(body.hardcoded_count, "hardcoded choice")} and {body.configurable_count} set by configuration.</p><Coverage of={body.coverage} />
    {body.findings.length ? <table className="table stackable"><thead><tr><th>What</th><th>Where</th><th>Suggestion</th></tr></thead><tbody>{body.findings.slice(0, 200).map((f, i) => <tr key={i}><td data-label="What">{f.description}</td><td data-label="Where" className="file">{f.file}:{f.line}</td><td data-label="Suggestion">{f.fix.replace(" — ", ": ")}</td></tr>)}</tbody></table> : <div className="empty"><p>No hardcoded choices matched our rules.</p></div>}</section>);
  return (<section><div className="row between"><h2>{body.repo || body.filename}</h2><div className="row">{kind === "repository" && <button className="btn plain slim" disabled={act.busy} onClick={() => act.run(async () => { download("cbom.cdx.json", "application/json", JSON.stringify(await call("/export-cbom", { method: "POST", body: repo }), null, 2)); return {}; })}>{act.busy ? "Preparing" : "Download CBOM"}</button>}<button className="btn plain slim" onClick={() => window.print()}>Print or save as PDF</button></div></div><Outcome of={act} />
    <CodeReport score={body.quantum_readiness_score} report={{ ...body, accepted: body.accepted_algorithms, readiness: body.pqc_readiness, files_scanned: body.scan_summary.files_scanned }} />
    <div className="note"><p>This result is not saved. <Link to="/register">Create a free account</Link> to keep scans and compare them.</p></div></section>);
}
