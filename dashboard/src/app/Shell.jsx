import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { call, isSignedIn } from "../lib.js";
import { Busy, Logo, Outcome, useAction, useMe } from "../ui.jsx";

const NAV = [["/app", "Overview"], ["/app/scans", "Scans"], ["/app/inventory", "Inventory"], ["/app/plan", "Plan"], ["/app/assets", "Assets"], ["/app/estate", "Network"], ["/app/report", "Report"], ["/app/alerts", "Alerts"], ["/app/team", "Team"]];
const TITLES = { ...Object.fromEntries(NAV), "/app/plan": "Migration plan", "/app/report": "Risk report", "/app/estate": "Corporate network", "/app/estate/inventory": "Cryptographic inventory", "/app/estate/certificates": "Certificates", "/app/estate/collectors": "Collectors", "/app/estate/evidence": "Evidence for standards", "/app/estate/report": "Executive report", "/app/estate/integrations": "Integrations", "/app/support": "Support", "/app/scan": "New scan", "/app/settings": "Settings", "/app/admin": "Administration" };

function Account({ me, onOut }) {
  const [open, setOpen] = useState(false), box = useRef(null), { pathname } = useLocation();
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return undefined;
    const away = (e) => { if (e.type === "keydown" ? e.key === "Escape" : !box.current.contains(e.target)) setOpen(false); };
    document.addEventListener("pointerdown", away); document.addEventListener("keydown", away);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", away); };
  }, [open]);
  return (<div className="account" ref={box}><button type="button" aria-expanded={open} aria-label={`${me.is_demo ? "Demo" : me.name || me.email.split("@")[0]}, account menu`} onClick={() => setOpen(!open)}>{me.is_demo ? "Demo" : me.name || me.email.split("@")[0]}</button>
    <div className={`account-menu ${open ? "" : "shut"}`}><div className="account-who">{me.is_demo ? "Demo visitor" : me.email}{me.org && <div className="quiet">{me.org.name}</div>}</div>
      <Link to="/app/settings">Settings</Link>{me.platform_admin && <Link to="/app/admin">Administration</Link>}<Link to="/">Home page</Link><Link to="/docs">Documentation</Link><Link to={me.is_demo ? "/contact?topic=support" : "/app/support"}>Support</Link>
      <button type="button" onClick={onOut}>{me.is_demo ? "Leave the demo" : "Sign out"}</button></div></div>);
}

export default function Shell() {
  const { me, ready, signOut, error } = useMe();
  const [stuck, setStuck] = useState(null);
  const [open, setOpen] = useState(false), [unread, setUnread] = useState(0);
  const { pathname, search } = useLocation(), go = useNavigate(), mail = useAction();
  useEffect(() => { setOpen(false); document.title = `${TITLES[pathname] || "Scan report"} | QuantumGuard`; }, [pathname]);
  useEffect(() => { if (me) call("/notifications").then((r) => setUnread(r.unread)).catch(() => {}); }, [me, pathname]);
  const isPublic = pathname === "/app/scan";
  if (!isPublic && !me) {
    if (!ready) return <main className="main"><Busy>Opening your dashboard. This can take a minute if the service was asleep</Busy></main>;
    return (<div className="page"><div className="wrap"><div className="auth"><Link to="/" className="logo" style={{ marginBottom: "2rem" }}><Logo /></Link>{error && isSignedIn() ? <div className="note bad"><p>{error}</p></div> : <><h1 style={{ fontSize: "2.1rem" }}>Sign in to continue</h1><p>This page shows saved scans, so we need to know who you are.</p></>}
      <div className="row"><Link className="btn" to={`/sign-in?next=${encodeURIComponent(pathname + search)}`}>Sign in</Link><Link className="btn plain" to="/demo">See the demo</Link></div></div></div></div>);
  }
  const find = (e) => { e.preventDefault(); setOpen(false); go(`/app/scans?search=${encodeURIComponent(new FormData(e.target).get("search").trim())}`); };
  return (<>
    <a className="skip" href="#content">Skip to content</a>
    <header className={`appbar ${open ? "open" : ""}`}><div className="in">
      <Link to="/" className="logo" aria-label="QuantumGuard home"><Logo /></Link>
      <button type="button" className="open-menu" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Close" : "Menu"}</button>
      <nav className="links" aria-label="Dashboard">{me ? NAV.map(([to, label]) => <NavLink key={to} to={to} end={to === "/app"}>{label}{to === "/app/alerts" && unread > 0 && <span className="count" aria-label={`${unread} unread`}>{unread}</span>}</NavLink>)
        : <><Link to="/">Home</Link><Link to="/docs">Documentation</Link><Link to="/sign-in">Sign in to save scans</Link></>}</nav>
      {me && <form role="search" onSubmit={find}><input type="search" name="search" aria-label="Search scans" placeholder="Search" /></form>}
      <Link className="btn slim" to="/app/scan">New scan</Link>
      {me && <Account me={me} onOut={() => signOut().then(() => go("/"), (e) => setStuck(e.message))} />}
    </div></header>
    <main className="main" id="content">
      {stuck && <div className="note bad" role="alert"><p>Not signed out. {stuck}</p></div>}
      {me?.is_demo && <div className="note"><p><strong>Demo with sample data.</strong> You can look at everything but not change it. <Link to="/register">Create a free account</Link> to use your own.</p></div>}
      {me && !me.is_demo && !me.email_verified && !me.email_ready && <div className="note warn"><p>Your e-mail address is not confirmed, so you cannot create or join an organization yet. We cannot send e-mail at the moment. To confirm it, sign out and choose "Continue with Google" with the same address. Your scans stay in this account.</p></div>}
      {me && !me.is_demo && !me.email_verified && me.email_ready && <div className="note warn"><p>Confirm your e-mail address to create or join an organization. We sent a link to {me.email}. <button className="linkish" disabled={mail.busy} onClick={() => mail.run(() => call("/auth/resend-verification", { method: "POST" }))}>Send it again</button></p><Outcome of={mail} /></div>}
      <Outlet />
    </main></>);
}
