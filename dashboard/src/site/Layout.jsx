import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router";
import { SITE } from "../config.jsx";
import { Logo, useMe } from "../ui.jsx";
import { metaFor } from "./meta.js";

export function useTitle() {
  const { pathname } = useLocation();
  useEffect(() => { document.title = metaFor(pathname).title; }, [pathname]);
}

export default function Layout() {
  const [open, setOpen] = useState(false);
  const { me, maybe } = useMe();
  const { pathname } = useLocation();
  useTitle();
  useEffect(() => setOpen(false), [pathname]);
  return (<>
    <a className="skip" href="#content">Skip to content</a>
    <header className={`top ${open ? "open" : ""}`}><div className="wrap">
      <Link to="/" className="logo" aria-label="QuantumGuard home"><Logo /></Link>
      <button className="btn plain slim menu-btn" aria-expanded={open} onClick={() => setOpen(!open)}>Menu</button>
      <nav aria-label="Main"><NavLink to="/platform">Platform</NavLink><NavLink to="/solutions">Solutions</NavLink><NavLink to="/resources">Resources</NavLink><NavLink to="/docs">Documentation</NavLink><NavLink to="/academy">Academy</NavLink><NavLink to="/about">About</NavLink></nav>
      {me || maybe ? <Link className="btn slim cta" to="/app">Open dashboard</Link>
        : <><Link className="signin" to="/sign-in">Sign in</Link><Link className="btn slim cta" to="/contact">Request a demo</Link></>}
    </div></header>
    <main id="content"><Outlet /></main>
    <footer className="foot"><div className="wrap">
      <div className="cols">
        <div><Link to="/" className="logo"><Logo /></Link><p>QuantumGuard is a product of {SITE.brandSite ? <a href={SITE.brandSite}>{SITE.brand}</a> : SITE.brand}, the brand of {SITE.company} in {SITE.place}.</p></div>
        <div><h2>Product</h2><ul><li><Link to="/platform">Platform</Link></li><li><Link to="/app/scan">Scan now</Link></li><li><Link to="/demo">See the demo</Link></li><li><Link to="/pricing">Pricing</Link></li></ul></div>
        <div><h2>Learn</h2><ul><li><Link to="/docs">Documentation</Link></li><li><Link to="/resources">Resources</Link></li><li><Link to="/academy">QuantumGuard Academy</Link></li><li><a href="https://github.com/cybersupe/quantumguard">Source code</a></li></ul></div>
        <div><h2>Company</h2><ul><li><Link to="/about">About {SITE.brand}</Link></li><li><Link to="/careers">Careers</Link></li><li><Link to="/contact">Contact</Link></li></ul></div>
        <div><h2>Trust</h2><ul><li><Link to="/security">Security</Link></li><li><Link to="/status">Service status</Link></li><li><Link to="/privacy">Privacy</Link></li><li><Link to="/terms">Terms</Link></li><li><Link to="/acceptable-use">Acceptable use</Link></li></ul></div>
      </div>
      <p className="base">© 2026 {SITE.company}. QuantumGuard is not affiliated with or endorsed by NIST.</p>
    </div></footer>
  </>);
}
