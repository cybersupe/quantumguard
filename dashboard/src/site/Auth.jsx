import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router";
import { Mail } from "../config.jsx";
import { call, setSignedIn } from "../lib.js";
import { Busy, Field, Outcome, useAction, useMe } from "../ui.jsx";

const Box = ({ title, children }) => <div className="page"><div className="wrap"><div className="auth"><h1 style={{ fontSize: "2.1rem" }}>{title}</h1>{children}</div></div></div>;

// Only ever go to a page of this app after signing in
const nextPage = (query) => { const to = query.get("next") || ""; return /^\/(app(\/|\?|$)|verify-email$)/.test(to) ? to : "/app"; };

const SSO_SAYS = {
  expired: "This sign-in took too long or was started in another browser. Please try again.", cancelled: "The company sign-in was cancelled.",
  server: "Your company's sign-in server did not accept us. Ask your administrator to check the settings.", token: "The answer from your company could not be trusted, so we did not use it. Tell your administrator.",
  address: "Your company sent an e-mail address that does not belong to its proven domains. Tell your administrator.", again: "Your company did not confirm a new sign-in. Ask your administrator to send the sign-in time (auth_time).",
  invite: "You have an account, but you are not in this organization. Ask its owner to invite you, accept the invitation, then try again.",
};
function CompanySignIn({ next, email: known = "", onBack }) {
  const act = useAction(), [email, setEmail] = useState(known);
  return (<Box title="Company sign-in"><p>Enter your work address. We send you to your company's own sign-in page.</p><form onSubmit={(e) => { e.preventDefault(); act.run(async () => { window.location.assign((await call("/auth/sso/start", { method: "POST", body: { email, next } })).url); return {}; }); }}>
    <Field label="Work e-mail" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required autoFocus /><Outcome of={act} /><div className="row"><button className="btn" disabled={act.busy}>{act.busy ? "One moment" : "Continue"}</button><button type="button" className="linkish" onClick={onBack}>Other ways to sign in</button></div></form></Box>);
}

export function SignIn({ register = false }) {
  const [company, setCompany] = useState(false);
  const [form, setForm] = useState({ email: "", password: "", name: "" });
  const [ticket, setTicket] = useState(null);
  const [code, setCode] = useState("");
  const [link, setLink] = useState(null);
  const [query] = useSearchParams();
  const go = useNavigate(), act = useAction(), { me, reload } = useMe(), sso = query.get("sso");
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const enter = async (body) => {
    if (body.link_required) { setLink(body); setForm({ ...form, password: "" }); return; }
    if (body.mfa_required) { setLink(null); setTicket(body.mfa_token); return; }
    setSignedIn(true);
    if (sso === "link") await call("/auth/sso/link", { method: "POST" });
    await reload(); go(nextPage(query), { replace: true });
  };
  // Back from the company's page: the session is already in the cookie
  useEffect(() => { if (sso === "done") { setSignedIn(true); reload().then(() => go(nextPage(query), { replace: true })); } }, []); // eslint-disable-line
  useEffect(() => { if (me && !me.is_demo && sso !== "link") go(nextPage(query), { replace: true }); }, [me]); // eslint-disable-line

  if (ticket) return (<Box title="Enter your code"><form onSubmit={(e) => { e.preventDefault(); act.run(async () => { await enter(await call("/auth/mfa/login", { method: "POST", body: { mfa_token: ticket, code } })); }); }}>
    <Field label="Code from your authenticator app" hint="You can use a recovery code instead." value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" required minLength={6} autoFocus />
    <Outcome of={act} /><div className="row"><button className="btn" disabled={act.busy}>{act.busy ? "Checking" : "Sign in"}</button><button type="button" className="linkish" onClick={() => { setTicket(null); act.clear(); }}>Start again</button></div></form></Box>);

  if (link) return (<Box title="Link your Google account">{link.password_set ? <form onSubmit={(e) => { e.preventDefault(); act.run(async () => { await enter(await call("/auth/google/link", { method: "POST", body: { link_token: link.link_token, password: form.password } })); }); }}>
    <p>{link.email} already has a QuantumGuard account with a password. Enter that password once. After that, Google opens the account.</p>
    <Field label="QuantumGuard password" type="password" value={form.password} onChange={set("password")} autoComplete="current-password" required autoFocus />
    <Outcome of={act} /><div className="row"><button className="btn" disabled={act.busy}>{act.busy ? "Checking" : "Link and sign in"}</button><button type="button" className="linkish" onClick={() => { setLink(null); act.clear(); }}>Start again</button></div><p style={{ marginTop: "1.5rem" }}><Link to="/forgot-password">Forgot your password?</Link></p></form>
    : <p>{link.email} already has an account that this Google account may not open. Write to <Mail to="support" />.</p>}</Box>);

  if (sso === "done") return <Box title="Signing you in"><Busy>One moment</Busy></Box>;
  if (company) return <CompanySignIn next={nextPage(query)} email={form.email} onBack={() => setCompany(false)} />;
  const to = query.get("next") ? `?next=${encodeURIComponent(nextPage(query))}` : "";
  return (<Box title={register ? "Create your account" : "Sign in"}>
    {sso === "failed" && <div className="note bad" role="alert"><p>{SSO_SAYS[query.get("why")] || SSO_SAYS.server}</p></div>}
    {sso === "link" && <div className="note"><p>Your company knows you, and you already have an account here. Sign in once the way you did before. After that, company sign-in opens this account.</p></div>}
    <button className="btn plain" style={{ width: "100%" }} disabled={act.busy} onClick={() => act.run(async () => { const { googleSignIn } = await import("../google.js"); await enter(await googleSignIn()); })}>Continue with Google</button>
    {!register && sso !== "link" && <button className="btn plain" style={{ width: "100%", marginTop: ".6rem" }} disabled={act.busy} onClick={() => { act.clear(); setCompany(true); }}>Use company sign-in</button>}
    <p className="quiet small" style={{ margin: "1.1rem 0", textAlign: "center" }}>or use your e-mail address</p>
    <form onSubmit={(e) => { e.preventDefault(); act.run(async () => { await enter(await call(register ? "/auth/register" : "/auth/login", { method: "POST", body: register ? form : { email: form.email, password: form.password } })); }); }}>
      {register && <Field label="Name (optional)" value={form.name} onChange={set("name")} autoComplete="name" maxLength={100} />}
      <Field label="E-mail" type="email" value={form.email} onChange={set("email")} autoComplete="email" required />
      <Field label="Password" type="password" value={form.password} onChange={set("password")} autoComplete={register ? "new-password" : "current-password"} minLength={register ? 8 : undefined} hint={register ? "At least 8 characters. A few random words work well." : undefined} required />
      <Outcome of={act} /><button className="btn" disabled={act.busy}>{act.busy ? "One moment" : register ? "Create account" : "Sign in"}</button></form>
    {register ? <><p style={{ marginTop: "1.5rem" }}>Already have an account? <Link to={`/sign-in${to}`}>Sign in</Link></p><p className="hint">By creating an account you agree to the <Link to="/terms">terms</Link> and <Link to="/privacy">privacy policy</Link>.</p></>
      : <p style={{ marginTop: "1.5rem" }}><Link to="/forgot-password">Forgot your password?</Link><br />New here? <Link to={`/register${to}`}>Create an account</Link></p>}
  </Box>);
}

export function Forgot() {
  const [email, setEmail] = useState(""); const act = useAction();
  return (<Box title="Reset your password"><p>We will send you a link to choose a new one.</p><form onSubmit={(e) => { e.preventDefault(); act.run(() => call("/auth/forgot-password", { method: "POST", body: { email } })); }}>
    <Field label="E-mail" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required /><Outcome of={act} /><button className="btn" disabled={act.busy}>{act.busy ? "Sending" : "Send the link"}</button></form><p style={{ marginTop: "1.5rem" }}><Link to="/sign-in">Back to sign in</Link></p></Box>);
}

const useToken = () => { const { hash } = useLocation(); return useState(() => new URLSearchParams(hash.slice(1)).get("token") || "")[0]; };

export function Reset() {
  const token = useToken(), act = useAction(); const [password, setPassword] = useState("");
  useEffect(() => { window.history.replaceState(null, "", window.location.pathname); }, []);
  if (!token) return <Box title="This link is incomplete"><p>Open the link from the e-mail again, or ask for a new one.</p><Link className="btn" to="/forgot-password">Ask for a new link</Link></Box>;
  return (<Box title="Choose a new password">{act.done ? <><Outcome of={act} /><Link className="btn" to="/sign-in">Sign in</Link></> : <form onSubmit={(e) => { e.preventDefault(); act.run(async () => { const r = await call("/auth/reset-password", { method: "POST", body: { token, password } }); setSignedIn(false); return r; }); }}>
    <Field label="New password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={8} required hint="At least 8 characters. This signs you out everywhere else." /><Outcome of={act} /><button className="btn" disabled={act.busy}>{act.busy ? "Saving" : "Save password"}</button></form>}</Box>);
}

/* The link counts only for the person signed in to that account, so it survives a sign-in on the way. */
const KEPT = "qg-verify";
const kept = { get: () => { try { return sessionStorage.getItem(KEPT) || ""; } catch { return ""; } }, set: (v) => { try { if (v) sessionStorage.setItem(KEPT, v); else sessionStorage.removeItem(KEPT); } catch { /* private mode: the link can be opened again */ } } };
export function Verify() {
  const link = useToken(), [token] = useState(() => link || kept.get()), act = useAction(), { me, ready, reload } = useMe(), started = useRef(false);
  useEffect(() => { window.history.replaceState(null, "", window.location.pathname); if (link) kept.set(link); }, []); // eslint-disable-line
  useEffect(() => { if (me && token && !started.current) { started.current = true; act.run(async () => { const r = await call("/auth/verify-email", { method: "POST", body: { token } }); kept.set(""); reload(); return r; }); } }, [me]); // eslint-disable-line
  if (!token) return <Box title="Confirm your e-mail address"><p>This link is incomplete. Open it from the e-mail again.</p></Box>;
  if (!me && !ready) return <Box title="Confirm your e-mail address"><Busy>Checking your link</Busy></Box>;
  if (!me) return <Box title="Confirm your e-mail address"><p>Sign in to the account that you want to confirm. If you did not create an account with us, close this page. Nothing will happen.</p><Link className="btn" to="/sign-in?next=/verify-email">Sign in</Link></Box>;
  return <Box title="Confirm your e-mail address">{act.busy ? <Busy>Checking your link</Busy> : <Outcome of={act} />}<Link className="btn" to="/app">Open the dashboard</Link></Box>;
}

export function Demo() {
  const act = useAction(), go = useNavigate(), { me, reload } = useMe();
  return (<div className="page"><div className="wrap"><h1>See it with sample data</h1><p className="lead">The demo opens a read-only dashboard for a made-up company.</p>
    <div className="prose"><p>The findings are real scanner output. The two applications are small samples that we wrote with outdated cryptography on purpose. They belong to no customer. Look at the comparison between the two scans of the web shop to see two problems being fixed.</p>
      {me && !me.is_demo && <div className="note warn"><p>You are signed in. Opening the demo signs you out of your own account in this browser.</p></div>}<Outcome of={act} />
      <button className="btn" disabled={act.busy} onClick={() => act.run(async () => { await call("/demo/session", { method: "POST" }); setSignedIn(true); await reload(); go("/app"); })}>{act.busy ? "Opening. This can take a minute if the service was asleep" : "Open the demo"}</button></div></div></div>);
}
