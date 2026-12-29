// Support requests, the organization's plan, and the risk report.
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { Mail } from "../config.jsx";
import { useQuery } from "../moves.jsx";
import { PQC, call, day, download, nameOf, plural, scoreText, toCsv, when } from "../lib.js";
import { Confirm, CopyText, Field, Load, Outcome, useAction, useApi, useMe } from "../ui.jsx";
import { Figures } from "./Report.jsx";
import { Empty, Head, NeedOrg, headline } from "./Pages.jsx";

// ── Support ──────────────────────────────────────────────────
const ABOUT = { question: "A question", problem: "Something does not work", billing: "Plan or payment", security: "A security concern" };
const STATE = { open: ["Waiting for us", "blue"], answered: ["Answered", "teal"], closed: ["Closed", ""] };
const State = ({ value }) => <span className={`tag ${STATE[value][1]}`}>{STATE[value][0]}</span>;

export function Support() {
  const { me } = useMe(), from = useApi("/support"), act = useAction(), go = useNavigate();
  const [form, setForm] = useState({ subject: "", category: "question", body: "", share: false });
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  return (<><Head title="Support">Your requests and our answers, kept in one place.</Head><Load from={from}>{(d) => (<>
    {d.tickets.length > 0 && <table className="table stackable"><thead><tr><th>Request</th><th>About</th><th>Status</th><th>Last change</th></tr></thead><tbody>{d.tickets.map((t) => <tr key={t.id}><td data-label="Request" className="strong"><div><Link to={`/app/support/${t.id}`}>{t.subject}</Link>{!t.mine && <div className="quiet">Shared by a colleague</div>}</div></td><td data-label="About">{ABOUT[t.category]}</td><td data-label="Status"><State value={t.status} /></td><td data-label="Last change">{when(t.updated_at)}</td></tr>)}</tbody></table>}
    {me.is_demo ? <div className="note"><p>The demo cannot send requests. <Link to="/contact?topic=support">Write to us here</Link> instead.</p></div>
      : !d.open_for_requests ? <div className="note warn"><p>We cannot take requests here yet. Write to <Mail to="support" />.</p></div>
        : <section><h2>New request</h2><form style={{ maxWidth: 620 }} onSubmit={(e) => { e.preventDefault(); act.run(async () => { const r = await call("/support", { method: "POST", body: form }); go(`/app/support/${r.id}`); return {}; }); }}>
          <Field label="Subject" value={form.subject} onChange={set("subject")} required minLength={3} maxLength={150} />
          <Field label="What is it about?">{(id) => <select id={id} value={form.category} onChange={set("category")}>{Object.entries(ABOUT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>}</Field>
          <Field label="Message" hint="Please leave out passwords, keys and customer data.">{(id) => <textarea id={id} required maxLength={5000} rows={6} value={form.body} onChange={set("body")} />}</Field>
          {me.org && <label className="check" style={{ marginBottom: "1.25rem" }}><input type="checkbox" checked={form.share} onChange={set("share")} /><span>Let the owner and admins of {me.org.name} read and answer it too</span></label>}
          <Outcome of={act} /><button className="btn" disabled={act.busy}>{act.busy ? "Sending" : "Send request"}</button><p className="hint">{d.email ? "We e-mail you when there is an answer." : "The answer appears here. We cannot send e-mail yet, so please look back."} There is no promised reply time during the beta.</p></form></section>}</>)}</Load></>);
}

const Thread = ({ messages }) => <ol className="thread">{messages.map((m) => <li key={m.id} className={m.from_staff ? "staff" : ""}><p className="quiet"><strong>{m.author}</strong>, {when(m.created_at)}</p><p style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{m.body}</p></li>)}</ol>;
function Answer({ onSend, act, label = "Send" }) {
  const [text, setText] = useState("");
  return <form style={{ maxWidth: 620, marginTop: "1.5rem" }} onSubmit={(e) => { e.preventDefault(); onSend(text).then((ok) => ok && setText("")); }}><Field label="Your message">{(id) => <textarea id={id} required maxLength={5000} rows={4} value={text} onChange={(e) => setText(e.target.value)} />}</Field><Outcome of={act} /><button className="btn" disabled={act.busy}>{label}</button></form>;
}
export function Ticket() {
  const { id } = useParams(), { me } = useMe(), from = useApi(`/support/${id}`), act = useAction();
  if (from.error?.status === 404) return <><Head title="Request not found">It may have been deleted, or it belongs to another account.</Head><Link className="btn" to="/app/support">All requests</Link></>;
  const doIt = (path, body) => act.run(async () => { const r = await call(`/support/${id}/${path}`, { method: "POST", body }); from.reload(); return r; });
  return (<><p className="crumb"><Link to="/app/support">All requests</Link></p><Load from={from}>{(t) => (<><Head title={t.subject} side={t.status !== "closed" && !me.is_demo && <button className="btn plain slim" disabled={act.busy} onClick={() => doIt("close")}>Close request</button>}><State value={t.status} /> {ABOUT[t.category]}{t.shared && ", shared with your organization's owner and admins"}</Head>
    <Thread messages={t.messages} />{!me.is_demo && <Answer act={act} onSend={(body) => doIt("messages", { body })} label={t.status === "closed" ? "Send and open again" : "Send"} />}</>)}</Load></>);
}

export function StaffSupport() {
  const [ask, change] = useQuery(), id = ask("ticket"), from = useApi(id ? `/admin/support/${id}` : "/admin/support"), act = useAction();
  const doIt = (path, method, body) => act.run(async () => { const r = await call(`/admin/support/${id}${path}`, { method, body }); from.reload(); return r; });
  return (<section><h2>Support requests</h2><Load from={from}>{(d) => id ? !d.messages ? null : (<><p className="crumb"><button className="linkish" onClick={() => change({ ticket: "" }, true)}>All support requests</button></p><h3>{d.subject}</h3><p><State value={d.status} /> {ABOUT[d.category]}, from {d.email}{d.org_name && ` at ${d.org_name}`}</p><Thread messages={d.messages} /><Answer act={act} label="Send answer" onSend={(body) => doIt("/messages", "POST", { body })} />{d.status !== "closed" && <p style={{ marginTop: "1rem" }}><button className="btn plain slim" disabled={act.busy} onClick={() => doIt("", "PATCH", { status: "closed" })}>Close request</button></p>}</>)
    : !d.tickets ? null : d.tickets.length ? <table className="table stackable"><thead><tr><th>Request</th><th>About</th><th>From</th><th>Status</th><th>Last change</th></tr></thead><tbody>{d.tickets.map((t) => <tr key={t.id}><td data-label="Request"><button className="linkish" onClick={() => change({ ticket: t.id }, true)}>{t.subject}</button></td><td data-label="About">{ABOUT[t.category]}</td><td data-label="From"><div>{t.email}<br />{t.org_name}</div></td><td data-label="Status"><State value={t.status} /></td><td data-label="Last change">{when(t.updated_at)}</td></tr>)}</tbody></table> : <Empty>No support requests yet.</Empty>}</Load></section>);
}

// ── The organization's plan ──────────────────────────────────
const money = (p) => `${new Intl.NumberFormat(undefined, { style: "currency", currency: p.currency.toUpperCase() }).format(p.amount / 100)} a ${p.interval}`;
const PAYS = { active: "Paid", trialing: "Trial", past_due: "Payment failed. Update your card to keep the plan", canceled: "Cancelled", unpaid: "Unpaid", incomplete: "Payment not finished", incomplete_expired: "Payment not finished", paused: "Paused" };
export function PlanTab() {
  const from = useApi("/org/subscription"), act = useAction(), [ask] = useQuery(), paid = ask("paid") === "1", tries = useRef(0);
  // Stripe tells us about a payment within seconds. Until then the page says so and looks again.
  useEffect(() => { if (!paid || !from.data || from.data.plan !== "free" || tries.current > 9) return undefined; const t = setTimeout(() => { tries.current += 1; from.reload(); }, 3000); return () => clearTimeout(t); }, [paid, from.data]); // eslint-disable-line
  const leave = (path) => act.run(async () => { window.location.assign((await call(`/org/subscription/${path}`, { method: "POST" })).url); return {}; });
  return (<Load from={from}>{(d) => (<>
    {paid && <div className={`note ${d.plan === "free" ? "" : "good"}`} role="status"><p>{d.plan === "free" ? "Thank you. We are waiting for Stripe to confirm the payment. This usually takes a few seconds." : "Your plan is active. Thank you."}</p></div>}
    <h2>{d.name}</h2>
    <p>{d.status ? `${PAYS[d.status] || d.status}.` : d.on_sale ? "You pay nothing." : "Every feature is included and there is nothing to buy."} {d.period_end && d.plan !== "free" && `${d.ends ? "Ends" : "Renews"} on ${day(d.period_end)}.`}</p>
    <table className="table"><thead><tr><th>Included</th><th className="num">Used now</th><th className="num">Limit</th></tr></thead><tbody>
      <tr><td>Assets</td><td className="num">{d.used.assets}</td><td className="num">{d.assets}</td></tr>
      <tr><td>Scans a day for each person or API key</td><td className="num">{d.used.scans_30_days} in 30 days</td><td className="num">{d.scans_a_day}</td></tr>
      <tr><td>Members</td><td className="num">{d.used.members}</td><td className="num">No limit</td></tr>
      <tr><td>Active API keys</td><td className="num">{d.used.api_keys}</td><td className="num">No limit</td></tr></tbody></table>
    <Outcome of={act} />
    {d.on_sale && d.plan === "free" && <section><h2>{d.team.name} plan</h2><p>Up to {d.team.assets} assets and {d.team.scans_a_day.toLocaleString()} scans a day for each person. {d.price ? `${money(d.price)}, plus tax where it applies.` : "The price is shown before you pay."}</p>{d.can_manage ? <button className="btn" disabled={act.busy} onClick={() => leave("checkout")}>Continue to payment</button> : <p className="quiet">Only the owner can buy or change a plan.</p>}<p className="hint">You pay on Stripe's page. We never see your card.</p></section>}
    {d.has_customer && <p style={{ marginTop: "1.5rem" }}><button className="btn plain" disabled={act.busy} onClick={() => leave("portal")}>Manage payment, invoices or cancel</button></p>}</>)}</Load>);
}

// ── Company sign-in ──────────────────────────────────────────
export function SsoTab() {
  const from = useApi("/org/sso"), act = useAction(), [domain, setDomain] = useState(""), [form, setForm] = useState(null), [ask, setAsk] = useState(null);
  const doIt = (path, method, body) => act.run(async () => { const r = await call(`/org/sso${path}`, { method, body }); from.reload(); return r; });
  return (<Load from={from}>{({ connection: c, domains, callbacks }) => {
    const proven = domains.some((d) => d.verified_at), f = form || { issuer: c?.issuer || "", client_id: c?.client_id || "", client_secret: "", default_role: c?.default_role || "viewer" }, set = (k) => (e) => setForm({ ...f, [k]: e.target.value });
    return (<div style={{ maxWidth: 760 }}><p>Let colleagues sign in with your company's own accounts: Microsoft Entra ID, Okta, Google Workspace or another OpenID Connect service.</p><Outcome of={act} />
      <section><h2>1. Prove your e-mail domains</h2>{domains.length > 0 && <table className="table stackable"><tbody>{domains.map((d) => <tr key={d.id}><td data-label="Domain" className="strong">{d.domain}</td><td data-label="Record">{d.verified_at ? <span className="tag teal">Proven</span> : <div>Add this TXT record in DNS:<div className="file">_quantumguard-sso.{d.domain}</div><div className="file">{d.token}</div><CopyText text={d.token} label="Copy value" /></div>}</td><td className="right">{!d.verified_at && <button className="btn plain slim" disabled={act.busy} onClick={() => doIt(`/domains/${d.id}/verify`, "POST")}>Check now</button>} <button className="linkish" disabled={act.busy} onClick={() => setAsk({ title: `Remove ${d.domain}?`, text: "People with this address can no longer use company sign-in.", label: "Remove domain", run: () => doIt(`/domains/${d.id}`, "DELETE") })}>Remove</button></td></tr>)}</tbody></table>}
        <form className="row" style={{ alignItems: "flex-end", marginTop: "1rem" }} onSubmit={(e) => { e.preventDefault(); doIt("/domains", "POST", { domain }).then((r) => r && setDomain("")); }}><div><label htmlFor="sd">Domain</label><input id="sd" required minLength={3} value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" /></div><button className="btn plain" disabled={act.busy}>Add domain</button></form></section>
      <section><h2>2. Connect your identity provider</h2><p>Create a web application there and enter {callbacks.length > 1 ? "these redirect addresses" : "this redirect address"}:</p>{callbacks.map((u) => <code key={u} className="secret" style={{ marginBottom: ".5rem" }}>{u}</code>)}
        <form style={{ marginTop: "1.25rem" }} onSubmit={(e) => { e.preventDefault(); doIt("", "POST", f).then((r) => r && setForm(null)); }}><Field label="Issuer address" type="url" required value={f.issuer} onChange={set("issuer")} placeholder="https://login.microsoftonline.com/your-tenant-id/v2.0" /><Field label="Client ID" required value={f.client_id} onChange={set("client_id")} autoComplete="off" /><Field label="Client secret" type="password" required={!c?.has_secret} value={f.client_secret} onChange={set("client_secret")} autoComplete="off" hint={c?.has_secret ? "A secret is saved. Leave this empty to keep it." : "We store it encrypted and never show it again."} />
          <Field label="Role for new people">{(id) => <select id={id} value={f.default_role} onChange={set("default_role")}><option value="viewer">Viewer</option><option value="member">Member</option><option value="auditor">Auditor</option></select>}</Field><button className="btn" disabled={act.busy}>Save connection</button></form></section>
      {c && <section><h2>3. Turn it on</h2><label className="check"><input type="checkbox" checked={c.enabled} disabled={act.busy || (!proven && !c.enabled)} onChange={(e) => doIt("", "PATCH", { enabled: e.target.checked })} /><span>Allow company sign-in{!proven && " (prove a domain first)"}</span></label>
        <label className="check" style={{ marginTop: ".8rem" }}><input type="checkbox" checked={c.required} disabled={act.busy || !c.enabled || !c.last_ok_at} onChange={(e) => (e.target.checked ? setAsk({ title: "Require company sign-in?", text: "Members with your domains are signed out and can no longer use a password or Google. You, the owner, still can, in case your provider fails.", label: "Require it", run: () => doIt("", "PATCH", { required: true }) }) : doIt("", "PATCH", { required: false }))} /><span>Require it for everyone with your domains{!c.last_ok_at && " (possible after the first successful sign-in)"}</span></label>
        <p className="hint" style={{ marginTop: "1rem" }}>{c.last_ok_at ? `Last successful sign-in: ${when(c.last_ok_at)}.` : "Nobody has signed in this way yet."} People you remove at your provider cannot sign in again, and an open session ends within 24 hours. Remove them on the People tab to end access at once.</p>
        <button className="btn plain slim" disabled={act.busy} onClick={() => setAsk({ title: "Remove company sign-in?", text: "Colleagues without a password must set one with \"Forgot your password?\", which needs working e-mail.", label: "Remove", run: () => doIt("", "DELETE") })}>Remove the connection</button></section>}
      {ask && <Confirm title={ask.title} text={ask.text} label={ask.label} onClose={() => setAsk(null)} onYes={ask.run} />}</div>); }}</Load>);
}

// ── Accepting a risk ─────────────────────────────────────────
const inDays = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
export function AcceptRisk({ task, onSave, onClose }) {
  const box = useRef(null), [form, setForm] = useState({ accept_reason: "", accept_until: inDays(90) });
  useEffect(() => { box.current.showModal(); }, []);
  return (<dialog ref={box} onClose={onClose} aria-labelledby="accept"><h2 id="accept">Accept this risk for now?</h2><p>{nameOf(task.algorithm)} in {task.target} stays as it is until the review date. Then we ask you again. Your name, the reason and the date appear in the risk report.</p>
    <form onSubmit={(e) => { e.preventDefault(); onSave({ status: "accepted", ...form }); box.current.close(); }}>
      <Field label="Reason">{(id) => <textarea id={id} required minLength={10} maxLength={1000} rows={3} value={form.accept_reason} onChange={(e) => setForm({ ...form, accept_reason: e.target.value })} />}</Field>
      <Field label="Look at it again on" type="date" required min={inDays(1)} max={inDays(364)} value={form.accept_until} onChange={(e) => setForm({ ...form, accept_until: e.target.value })} />
      <div className="row"><button className="btn">Accept risk</button><button type="button" className="btn plain" onClick={() => box.current.close()}>Cancel</button></div></form></dialog>);
}

// ── Risk report ──────────────────────────────────────────────
const change = (now, before) => before == null ? "" : now === before ? "No change" : now < before ? `${before - now} fewer` : `${now - before} more`;
export function RiskReport() {
  const { me } = useMe(), from = useApi(me.org ? "/risk-report" : null), act = useAction();
  if (!me.org) return <><Head title="Risk report" /><NeedOrg what="Risk reports" /></>;
  const csv = (d) => download("quantumguard-risk-report.csv", "text/csv", toCsv(["Project", "Importance", "Weak now", "For quantum", "Score", "Whole project read", "Scanned", "Weak before", "For quantum before"],
    d.projects.map((p) => [p.target, p.importance || "not set", p.weak, p.quantum, p.score, p.complete ? "yes" : "no", p.scanned_at, p.before?.weak, p.before?.quantum])));
  return (<Load from={from}>{(d) => {
    if (!d.projects.length && !d.domains.length) return <><Head title="Risk report" /><Empty to="/app/scan" label="Run a scan">The report is made from your organization's scans. There are none yet.</Empty></>;
    const t = d.totals, [title, sub] = headline({ weak: t.weak, quantum: t.quantum, code: t.projects, domains: t.domains, verified: t.verified }), partial = d.projects.filter((p) => !p.complete), review = d.accepted.filter((a) => a.review_now).length;
    return (<><p className="quiet">Cryptographic risk report for {d.organization}, {day(d.made_at)}</p><h1 className="big">{title}</h1><p className="lead-in">{sub}</p>
      <div className="row noprint" style={{ marginBottom: "1.75rem" }}><button className="btn slim" onClick={() => window.print()}>Print or save as PDF</button><button className="btn plain slim" onClick={() => csv(d)}>Download as CSV</button>{d.mail?.possible && <label className="inline">By e-mail <select value={d.mail.every} disabled={act.busy} onChange={(e) => { const every = e.target.value; act.run(async () => { const r = await call("/risk-report/mail", { method: "POST", body: { every } }); from.reload(); return r; }); }}><option value="never">Never</option><option value="week">Every week</option><option value="month">Every month</option></select></label>}</div><div className="noprint"><Outcome of={act} /></div>
      {partial.length > 0 && <div className="note warn"><p>There may be more. These were not read completely: {partial.map((p) => p.target).join(", ")}.</p></div>}
      <Figures items={[["Projects", t.projects], t.domains > 0 && ["Domains with post-quantum key exchange", `${t.verified} of ${t.domains}`, "verified"], ["Plan", d.tasks.total ? `${d.tasks.done} of ${d.tasks.total}` : "Empty", "tasks done"], ["Overdue", d.tasks.overdue.length, "tasks"], ["Accepted risks", d.accepted.length, review ? `${review} to review now` : ""]]} />
      {d.projects.length > 0 && <section><h2>Projects, most important first</h2><table className="table stackable"><thead><tr><th>Project</th><th>Importance</th><th className="num">Weak now</th><th className="num">For quantum</th><th className="num">Score</th><th>Change in {d.days} days</th></tr></thead><tbody>{d.projects.map((p) => <tr key={p.scan_id}><td data-label="Project" className="strong"><div><Link to={`/app/scans/${p.scan_id}`}>{p.target}</Link><div className="quiet">Scanned {day(p.scanned_at)}</div></div></td><td data-label="Importance">{p.importance ? { high: "High", normal: "Normal", low: "Low" }[p.importance] : "Not set"}</td><td data-label="Weak now" className="num">{p.weak}</td><td data-label="For quantum" className="num">{p.quantum}</td><td data-label="Score" className="num">{scoreText(p.score, p.complete)}</td><td data-label="Change">{p.before ? <>Weak: {change(p.weak, p.before.weak).toLowerCase()}<br />For quantum: {change(p.quantum, p.before.quantum).toLowerCase()}</> : "Nothing to compare"}</td></tr>)}</tbody></table><p className="hint">A change is shown only when both scans read the whole project with the same rules. Set the importance on the <Link to="/app/assets">Assets</Link> page.</p></section>}
      {d.domains.length > 0 && <section><h2>Domains</h2><table className="table stackable"><thead><tr><th>Domain</th><th>Grade</th><th>Post-quantum key exchange</th><th>Certificate</th></tr></thead><tbody>{d.domains.map((x) => <tr key={x.scan_id}><td data-label="Domain" className="strong"><Link to={`/app/scans/${x.scan_id}`}>{x.target}</Link></td><td data-label="Grade">{x.grade}</td><td data-label="Post-quantum">{PQC[x.pqc]}</td><td data-label="Certificate">{x.certificate_days == null ? "Unknown" : x.certificate_days < 0 ? "Expired" : `${plural(x.certificate_days, "day")} left`}</td></tr>)}</tbody></table></section>}
      <section><h2>Overdue work</h2>{d.tasks.overdue.length ? <table className="table stackable"><thead><tr><th>Replace</th><th>In</th><th>Owner</th><th>Was due</th></tr></thead><tbody>{d.tasks.overdue.map((x) => <tr key={x.id}><td data-label="Replace" className="strong">{nameOf(x.algorithm)}</td><td data-label="In">{x.target}</td><td data-label="Owner">{x.owner_name || "Nobody"}</td><td data-label="Was due">{day(x.due_on)}</td></tr>)}</tbody></table> : <p>{d.tasks.unfinished ? "Nothing with a due date is late." : "No work is planned."}</p>}{d.tasks.unfinished > 0 && (d.tasks.no_owner > 0 || d.tasks.no_date > 0) && <p className="quiet" style={{ marginTop: "1rem" }}>Unfinished tasks: {d.tasks.unfinished}. Without an owner: {d.tasks.no_owner}. Without a date: {d.tasks.no_date}. <Link className="noprint" to="/app/plan">Open the plan</Link></p>}</section>
      <section><h2>Accepted risks</h2>{d.accepted.length ? <table className="table stackable"><thead><tr><th>What</th><th>In</th><th>Reason</th><th>Accepted by</th><th>Review on</th></tr></thead><tbody>{d.accepted.map((a) => <tr key={a.id}><td data-label="What" className="strong">{nameOf(a.algorithm)}</td><td data-label="In">{a.target}</td><td data-label="Reason">{a.accept_reason || "None given"}</td><td data-label="Accepted by"><div>{a.accepted_by || "Unknown"}{a.accepted_at && <div className="quiet">{day(a.accepted_at)}</div>}</div></td><td data-label="Review on">{a.accept_until ? day(a.accept_until) : "No date"} {a.review_now && <span className="tag amber">Review now</span>}</td></tr>)}</tbody></table> : <p>None.</p>}</section>
      <p className="hint" style={{ marginTop: "2.5rem" }}>Made from the newest saved scan of each target. Pattern-based scans can miss problems and report some that are not real. This is not a security audit, a compliance assessment or a certification.</p></>); }}</Load>);
}
