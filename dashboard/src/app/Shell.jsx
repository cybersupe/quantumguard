import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { call, isSignedIn } from "../lib.js";
import { Busy, Logo, Outcome, useAction, useMe } from "../ui.jsx";

const NAV = [["/app", "Overview"], ["/app/scan", "New scan"], ["/app/scans", "Scans"], ["/app/inventory", "Inventory"], ["/app/plan", "Migration plan"], ["/app/assets", "Assets"], ["/app/alerts", "Alerts"], ["/app/team", "Team"], ["/app/settings", "Settings"]];
const TITLES = { ...Object.fromEntries(NAV), "/app/admin": "Administration" };

export default function Shell() {
  const { me, ready, signOut, error } = useMe();
  const [stuck, setStuck] = useState(null);
  const [open, setOpen] = useState(false), [unread, setUnread] = useState(0);
  const { pathname, search } = useLocation(), go = useNavigate(), mail = useAction();
  useEffect(() => { setOpen(false); window.scrollTo(0, 0); document.title = `${TITLES[pathname] || "Scan report"} | QuantumGuard`; }, [pathname]);
  useEffect(() => { if (me) call("/notifications").then((r) => setUnread(r.unread)).catch(() => {}); }, [me, pathname]);
  const isPublic = pathname === "/app/scan";
  if (!isPublic && !me) {
    if (!ready) return <main className="main"><Busy>Opening your dashboard. This can take a minute if the service was asleep</Busy></main>;
    return (<div className="page"><div className="wrap"><div className="auth"><Link to="/" className="logo" style={{ marginBottom: "2rem" }}><Logo /></Link>{error && isSignedIn() ? <div className="note bad"><p>{error}</p></div> : <><h1 style={{ fontSize: "2.1rem" }}>Sign in to continue</h1><p>This page shows saved scans, so we need to know who you are.</p></>}
      <div className="row"><Link className="btn" to={`/sign-in?next=${encodeURIComponent(pathname + search)}`}>Sign in</Link><Link className="btn plain" to="/demo">See the demo</Link></div></div></div></div>);
  }
  return (<div className="shell">
    <a className="skip" href="#content">Skip to content</a>
    <div className="bar"><Link to="/" className="logo"><Logo /></Link><button className="btn plain slim" aria-expanded={open} onClick={() => setOpen(true)}>Menu</button></div>
    <aside className={`side ${open ? "open" : ""}`}>
      <div className="row between"><Link to="/" className="logo"><Logo /></Link>{open && <button className="btn plain slim" style={{ color: "#fff" }} onClick={() => setOpen(false)}>Close</button>}</div>
      <nav aria-label="Dashboard">{(me ? NAV : [["/app/scan", "New scan"]]).map(([to, label]) => <NavLink key={to} to={to} end={to === "/app"} className="item">{label}{to === "/app/alerts" && unread > 0 && <span className="count" aria-label={`${unread} unread`}>{unread}</span>}</NavLink>)}
        {me?.platform_admin && <NavLink to="/app/admin" className="item">Administration</NavLink>}</nav>
      <div className="grow" /><nav aria-label="Help"><Link className="item" to="/docs">Documentation</Link><Link className="item" to="/contact?topic=support">Get help</Link></nav>
      <div className="who">{me ? <>{me.is_demo ? "Demo visitor" : me.email}{me.org && <div className="quiet" style={{ color: "#9fb2cc" }}>{me.org.name}</div>}<button className="linkish" onClick={() => signOut().then(() => go("/"), (e) => setStuck(e.message))}>{me.is_demo ? "Leave the demo" : "Sign out"}</button>{stuck && <div role="alert">Not signed out. {stuck}</div>}</> : <><Link to="/sign-in" style={{ color: "#a9c1ff" }}>Sign in</Link> to save scans</>}</div>
    </aside>
    <main className="main" id="content">
      {me?.is_demo && <div className="note"><p><strong>Demo with sample data.</strong> You can look at everything but not change it. <Link to="/register">Create a free account</Link> to use your own.</p></div>}
      {me && !me.is_demo && !me.email_verified && !me.email_ready && <div className="note warn"><p>Your e-mail address is not confirmed, so you cannot create or join an organization yet. We cannot send e-mail at the moment. To confirm it, sign out and choose "Continue with Google" with the same address. Your scans stay in this account.</p></div>}
      {me && !me.is_demo && !me.email_verified && me.email_ready && <div className="note warn"><p>Confirm your e-mail address to create or join an organization. We sent a link to {me.email}. <button className="linkish" disabled={mail.busy} onClick={() => mail.run(() => call("/auth/resend-verification", { method: "POST" }))}>Send it again</button></p><Outcome of={mail} /></div>}
      <Outlet />
    </main></div>);
}
