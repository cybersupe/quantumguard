// Moving between pages: where you were on each page, filters that live in the address, and pages that fail to load.
import { Component, useCallback, useEffect, useRef } from "react";
import { useLocation, useNavigationType, useSearchParams } from "react-router";

const STORE = "qg.places";
let places = {};

/* A new page starts at the top. Back, Forward and Refresh return to the place you had, also when the page first has
   to load its data and is still too short. */
export function KeepPlace() {
  const { key, pathname, search, hash } = useLocation(), how = useNavigationType(), last = useRef(null);
  useEffect(() => {
    window.history.scrollRestoration = "manual";
    const save = () => { try { sessionStorage.setItem(STORE, JSON.stringify(Object.fromEntries(Object.entries(places).slice(-50)))); } catch { /* private browsing */ } };
    window.addEventListener("pagehide", save);
    return () => window.removeEventListener("pagehide", save);
  }, []);
  useEffect(() => {
    if (!last.current) { try { places = { ...JSON.parse(sessionStorage.getItem(STORE) || "{}"), ...places }; } catch { /* nothing kept */ } }
    const id = key + pathname + hash, before = last.current, here = pathname + search;
    last.current = { pathname, here };
    let timer, want = null;
    const remember = () => { delete places[id]; places[id] = window.scrollY; };
    const stop = () => { clearInterval(timer); want = null; };
    const listen = () => window.addEventListener("scroll", remember, { passive: true });
    if (how === "POP") want = id in places ? () => places[id] : hash ? () => null : () => 0;
    else if (hash) want = () => null;
    else if (before?.pathname !== pathname || (how === "REPLACE" && before.here === here)) want = () => 0;
    const place = want?.(), started = Date.now();
    const go = () => {
      if (!want) return true;
      if (place === null) { const to = document.getElementById(decodeURIComponent(hash.slice(1))); to?.scrollIntoView(); return !!to; }
      window.scrollTo(0, place);
      return Math.abs(window.scrollY - place) < 2;
    };
    const user = ["wheel", "touchstart", "keydown", "pointerdown"];
    user.forEach((e) => window.addEventListener(e, stop, { passive: true }));
    if (go()) listen(); else timer = setInterval(() => { if (!want || go() || Date.now() - started > 8000) { clearInterval(timer); listen(); } }, 60);
    return () => { clearInterval(timer); window.removeEventListener("scroll", remember); user.forEach((e) => window.removeEventListener(e, stop)); };
  }, [key, pathname, search, hash]); // eslint-disable-line
  return null;
}

/* Filters and tabs belong in the address, so that Refresh, Back and a shared link show the same thing.
   change({ tab: "log" }) replaces the address. With push, Back undoes the change. */
export function useQuery() {
  const [query, setQuery] = useSearchParams();
  const change = useCallback((values, push = false) => {
    const next = new URLSearchParams(window.location.search);
    Object.entries(values).forEach(([k, v]) => (v ? next.set(k, v) : next.delete(k)));
    setQuery(next, { replace: !push });
  }, [setQuery]);
  return [(name) => query.get(name) || "", change];
}

/* After a release, a tab that was opened before it asks for files that no longer exist. Loading the page again
   fetches the new ones. We do that once by ourselves, then leave it to the reader. */
const TRIED = "qg.reloaded";
if (typeof window !== "undefined") window.addEventListener("vite:preloadError", (e) => {
  try {
    if (!navigator.onLine || Date.now() - Number(sessionStorage.getItem(TRIED) || 0) < 30000) return;
    sessionStorage.setItem(TRIED, String(Date.now()));
    e.preventDefault(); window.location.reload();
  } catch { /* the message below appears instead */ }
});

class Boundary extends Component {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidUpdate(before) { if (this.state.failed && before.at !== this.props.at) this.setState({ failed: false }); }
  render() {
    if (!this.state.failed) return this.props.children;
    return (<main className="page"><div className="wrap"><h1>This page did not load</h1><p className="lead">Your connection may have dropped, or we may have just released a new version. Nothing you saved is lost.</p>
      <div className="row"><button className="btn" onClick={() => window.location.reload()}>Load the page again</button><a className="btn plain" href="/">Go to the home page</a></div></div></main>);
  }
}
export function CatchErrors({ children }) { const { key } = useLocation(); return <Boundary at={key}>{children}</Boundary>; }
