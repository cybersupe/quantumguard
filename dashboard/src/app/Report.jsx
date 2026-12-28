import { useMemo, useState } from "react";
import { PQC, INFO, counted, day, findingsCsv, download, isQuantum, nameOf, plural, posture, relatedControls, scoreText } from "../lib.js";
import { Lifelines, Severity } from "../ui.jsx";

export const Figures = ({ items }) => <dl className="figures">{items.filter(Boolean).map(([k, v, s]) => <div key={k}><dt>{k}</dt><dd>{v}{s && <small>{s}</small>}</dd></div>)}</dl>;

const lifeOf = (id) => isQuantum(id) && id !== "WEAK_KEY_SIZE" ? "replace_2030" : id === "SHA1" ? "sha1" : "ended";
const CRYPTO = new Set(Object.keys(INFO).filter((k) => !["WEAK_TLS", "HARDCODED_SECRET", "WEAK_RANDOM", "JWT_NONE_ALG"].includes(k)));

/* What the scanner did not read. A partial scan must never look like a clean one. */
export function Coverage({ of: c, warning }) {
  if (!c || (c.complete && !c.folders_skipped?.length && !c.unresolved_count)) return warning ? <div className="note warn"><p>{warning}</p></div> : null;
  const more = (c.skipped_count || 0) - (c.skipped?.length || 0);
  return (<>{!c.complete && <div className="note warn" role="note"><p><strong>This scan is not complete.</strong> {warning || "Some files were not read."}</p>
    {c.skipped?.length > 0 && <details><summary>Files not read or only partly read ({c.skipped_count})</summary><ul className="file">{c.skipped.map((s) => <li key={s.file + s.reason}>{s.file}: {s.reason}</li>)}{more > 0 && <li>and {more} more</li>}</ul></details>}</div>}
    {c.complete && warning && <div className="note warn"><p>{warning}</p></div>}
    {c.unresolved?.length > 0 && <details style={{ marginBottom: "1.25rem" }}><summary>Calls to check yourself: we could not tell which algorithm they use ({c.unresolved_count})</summary><ul className="file">{c.unresolved.map((u) => <li key={u.file + u.line + u.call}>{u.file}:{u.line} {u.call}</li>)}{c.unresolved_count > c.unresolved.length && <li>and {c.unresolved_count - c.unresolved.length} more</li>}</ul></details>}
    {c.folders_skipped?.length > 0 && <details className="small" style={{ marginBottom: "1.25rem" }}><summary>Folders we leave out as other people's or generated code ({c.folders_skipped.length})</summary><p className="file">{c.folders_skipped.join(", ")}</p></details>}</>);
}

export function CodeReport({ score, report }) {
  const all = report.findings || [], sure = counted(all);
  const [filter, setFilter] = useState({ text: "", kind: "", low: false });
  const groups = useMemo(() => Object.entries(sure.reduce((a, f) => ({ ...a, [f.vulnerability]: (a[f.vulnerability] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1]), [report]); // eslint-disable-line
  const shown = (filter.low ? all : sure).filter((f) => (!filter.kind || f.vulnerability === filter.kind) && (f.file + nameOf(f.vulnerability)).toLowerCase().includes(filter.text.toLowerCase()));
  const [count, setCount] = useState(100);
  return (<>
    <Figures items={[["Score", scoreText(score, report.coverage?.complete), report.coverage && !report.coverage.complete ? "out of 100, partial scan" : "out of 100"], ["To replace for quantum", sure.filter((f) => isQuantum(f.vulnerability)).length], ["Weak today", sure.filter((f) => !isQuantum(f.vulnerability)).length], ["Files read", report.files_scanned ?? "Not recorded"]]} />
    <p className="strong" style={{ fontSize: "1.1rem" }}>{posture(all, report.coverage?.complete !== false)}.</p>
    <Coverage of={report.coverage} warning={report.warning} />
    {report.findings_truncated && <div className="note warn"><p>This project has {report.findings_total} findings. We saved the {all.length} most serious ones.</p></div>}
    {groups.some(([id]) => CRYPTO.has(id)) && <section><h2>How long you can keep using what we found</h2>
      <Lifelines small rows={[...groups.filter(([id]) => CRYPTO.has(id)).map(([id, n]) => ({ name: nameOf(id), note: plural(n, "use"), life: lifeOf(id) })), ...(report.accepted || []).filter((a) => a.name !== "TLS 1.3 required").slice(0, 4).map((a) => ({ name: a.name, note: `${plural(a.count, "use")}, fine to keep`, life: "on" }))]} caption="Dates from NIST IR 8547 and NIST's SHA-1 retirement plan." /></section>}
    <section><div className="row between"><h2>Findings</h2><button className="btn plain slim noprint" disabled={!all.length} onClick={() => download("quantumguard-findings.csv", "text/csv", findingsCsv(filter.low ? all : sure))}>Download CSV</button></div>
      {all.length > 0 && <div className="row noprint" style={{ marginBottom: "1rem" }}><input aria-label="Search findings" placeholder="Search files" style={{ width: 220 }} value={filter.text} onChange={(e) => setFilter({ ...filter, text: e.target.value })} />
        <select aria-label="Finding type" value={filter.kind} onChange={(e) => setFilter({ ...filter, kind: e.target.value })}><option value="">All types</option>{groups.map(([id]) => <option key={id} value={id}>{nameOf(id)}</option>)}</select>
        <label className="check"><input type="checkbox" checked={filter.low} onChange={(e) => setFilter({ ...filter, low: e.target.checked })} />Show {all.length - sure.length} low-confidence</label></div>}
      {shown.length ? <><table className="table stackable"><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Confidence</th><th>Replace with</th></tr></thead><tbody>{shown.slice(0, count).map((f, i) => <tr key={f.id || i}><td data-label="Severity"><Severity value={f.severity} /></td><td data-label="Finding" title={INFO[f.vulnerability]?.[2]}>{nameOf(f.vulnerability)}{f.hybrid && <div className="quiet small">Probably hybrid with ML-KEM</div>}</td><td data-label="Where" className="file">{f.file}:{f.line}{f.resolved && <div className="quiet small">works out to {f.resolved}</div>}</td><td data-label="Confidence">{f.confidence?.toLowerCase()}</td><td data-label="Replace with">{f.replacement}</td></tr>)}</tbody></table>
        {shown.length > count && <p style={{ marginTop: "1rem" }}><button className="btn plain slim noprint" onClick={() => setCount(count + 200)}>Show more ({shown.length - count} left)</button></p>}</> : <div className="empty"><p>{all.length ? "Nothing matches this filter." : report.coverage?.complete === false ? "Nothing matched in the files we read. The files listed above were not checked." : "No known risks matched. This is not proof that none exist: see what the scanner cannot see in the documentation."}</p></div>}</section>
    {groups.length > 0 && <section><h2>What these findings mean</h2><dl>{groups.map(([id]) => <div key={id} style={{ marginBottom: ".8rem" }}><dt className="strong">{nameOf(id)}</dt><dd style={{ margin: 0 }}>{INFO[id]?.[2]}</dd></div>)}</dl></section>}
    {report.readiness && <section><h2>Post-quantum algorithms</h2><table className="table stackable"><thead><tr><th>Algorithm</th><th>Standard</th><th>Status</th></tr></thead><tbody>{Object.entries(report.readiness.algorithms).map(([name, a]) => <tr key={name}><td data-label="Algorithm" className="strong">{name}</td><td data-label="Standard">{a.standard}</td><td data-label="Status">{a.note}</td></tr>)}</tbody></table></section>}
    {report.accepted?.length > 0 && <section><h2>Good cryptography in use</h2><table className="table stackable"><thead><tr><th>Algorithm</th><th>Standard</th><th className="num">Uses</th><th>First place</th></tr></thead><tbody>{report.accepted.map((a) => <tr key={a.name}><td data-label="Algorithm">{a.name}</td><td data-label="Standard">{a.standard || "No NIST standard"}</td><td data-label="Uses" className="num">{a.count}</td><td data-label="First place" className="file">{a.places[0]?.file}:{a.places[0]?.line}</td></tr>)}</tbody></table></section>}
    <section><h2>Related NIST SP 800-53 controls</h2><p className="quiet">Controls these findings relate to. This is not a compliance assessment, which needs a review of your whole system.</p><table className="table"><tbody>{relatedControls(all).map((c) => <tr key={c.id}><td className="strong nowrap">{c.id}</td><td>{c.name}</td><td className="right nowrap">{c.count ? plural(c.count, "finding") : "None"}</td></tr>)}</tbody></table></section>
  </>);
}

export function TlsReport({ score, report: r }) {
  const cert = r.certificate || {};
  return (<>
    <Figures items={[["Grade", r.grade, r.grade_description?.replace(" — ", ", ").toLowerCase()], ["Post-quantum key exchange", PQC[r.pqc_key_exchange_status], r.pqc_group], ["TLS version", r.tls_version?.replace("TLSv", "")], ["Certificate", cert.days_until_expiry != null ? `${cert.days_until_expiry} days` : "Unknown", "until it expires"]]} />
    {r.pqc_key_exchange_status === "supported" && <div className="note warn"><p>This is an older report. It shows that the server offered post-quantum key exchange, not that a connection used it. Check the domain again for a verified answer.</p></div>}
    <p>{r.quantum_explanation}</p>
    <section><h2>What to do next</h2><p>{r.nist_recommendation}</p>{r.issues?.length > 0 && <ul>{r.issues.map((t) => <li key={t}>{t.replace(" — ", ": ")}</li>)}</ul>}</section>
    <section><h2>Details</h2><table className="table"><tbody>{[["Score", `${score} out of 100`], ["Cipher", `${r.cipher_suite}, ${r.cipher_bits} bit`], ["Key exchange", r.key_exchange], ["Certificate key", cert.public_key], ["Issued by", cert.issuer_cn], ["Expires", cert.cert_expires && day(cert.cert_expires)], ["Good", r.strengths?.map((t) => t.replace(" — ", ", ")).join("; ")]].filter(([, v]) => v).map(([k, v]) => <tr key={k}><td className="strong">{k}</td><td>{v}</td></tr>)}</tbody></table></section>
  </>);
}
