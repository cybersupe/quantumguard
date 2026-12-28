import { createContext, useCallback, useContext, useEffect, useId, useRef, useState } from "react";
import { call, getSession, onSession, setSession } from "./lib.js";

export const Logo = () => (<>
  <svg viewBox="0 0 34 26" aria-hidden="true"><circle cx="12" cy="11.5" r="8.5" fill="none" stroke="currentColor" strokeWidth="3.6" /><path d="M12 20h22" stroke="#25a897" strokeWidth="3.6" /></svg>QuantumGuard</>);

// ── Who is signed in ─────────────────────────────────────────
const Me = createContext({ me: null, ready: false, reload: () => {} });
export const useMe = () => useContext(Me);
export function MeProvider({ children }) {
  const [state, setState] = useState({ me: null, ready: false });
  const reload = useCallback(async () => {
    if (!getSession()) { setState({ me: null, ready: true }); return; }
    try { setState({ me: await call("/auth/me"), ready: true }); }
    catch (e) { setState((s) => ({ me: getSession() ? s.me : null, ready: true, error: getSession() ? e.message : null })); }
  }, []);
  useEffect(() => { reload(); return onSession((s) => { if (!s) setState({ me: null, ready: true }); }); }, [reload]);
  const signOut = useCallback(() => setSession(null), []);
  return <Me.Provider value={{ ...state, reload, signOut }}>{children}</Me.Provider>;
}

// ── Loading data ─────────────────────────────────────────────
export function useApi(path) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    if (!path) return undefined;
    const stop = new AbortController();
    setState((s) => ({ ...s, loading: true }));
    call(path, { signal: stop.signal }).then((data) => setState({ data, error: null, loading: false }))
      .catch((e) => { if (e.name !== "AbortError") setState({ data: null, error: e, loading: false }); });
    return () => stop.abort();
  }, [path, turn]);
  return { ...state, reload: useCallback(() => setTurn((t) => t + 1), []) };
}

export const Busy = ({ children = "Loading" }) => <div role="status"><div className="busy" /><p className="quiet">{children}</p></div>;
export function Load({ from, children, busy }) {
  if (from.error) return <div className="note bad" role="alert"><p>{from.error.message}</p><button className="btn plain slim" onClick={from.reload}>Try again</button></div>;
  if (!from.data) return <Busy>{busy}</Busy>;
  return children(from.data);
}

// Runs an action, shows that it is running, and says how it ended
export function useAction() {
  const [state, setState] = useState({ busy: false, error: null, done: null });
  const run = useCallback(async (work) => {
    setState({ busy: true, error: null, done: null });
    try { const result = await work(); setState({ busy: false, error: null, done: result?.message || null }); return result ?? true; }
    catch (e) { setState({ busy: false, error: e.name === "AbortError" ? null : e.message, done: null }); return null; }
  }, []);
  return { ...state, run, clear: useCallback(() => setState({ busy: false, error: null, done: null }), []) };
}
export const Outcome = ({ of }) => of.error ? <div className="note bad" role="alert"><p>{of.error}</p></div> : of.done ? <div className="note good" role="status"><p>{of.done}</p></div> : null;

export function Field({ label, hint, children, ...input }) {
  const id = useId();
  return (<div className="field"><label htmlFor={id}>{label}</label>
    {children ? children(id) : <input id={id} aria-describedby={hint ? `${id}h` : undefined} {...input} />}
    {hint && <p className="hint" id={`${id}h`}>{hint}</p>}</div>);
}

export function Confirm({ title, text, label, onYes, onClose, danger = true, children }) {
  const box = useRef(null);
  useEffect(() => { box.current.showModal(); }, []);
  return (<dialog ref={box} onClose={onClose} aria-labelledby="ask"><h2 id="ask">{title}</h2><p>{text}</p>{children}
    <div className="row"><button className={`btn ${danger ? "danger" : ""}`} onClick={() => { onYes(); box.current.close(); }}>{label}</button>
      <button className="btn plain" onClick={() => box.current.close()}>Cancel</button></div></dialog>);
}

export function CopyText({ text, label = "Copy" }) {
  const [done, setDone] = useState(false);
  return <button type="button" className="btn plain slim" onClick={() => navigator.clipboard.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 2000); })}>{done ? "Copied" : label}</button>;
}

export const Severity = ({ value }) => <span className={`tag ${{ CRITICAL: "red", HIGH: "amber" }[value] || ""}`}>{{ CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low" }[value] || value}</span>;

// ── Algorithm lifelines ──────────────────────────────────────
// Dates: NIST IR 8547 (public-key algorithms), NIST's SHA-1 retirement notice, SP 800-131A (Triple DES).
const FROM = 2024, TO = 2040, at = (year) => `${((year - FROM) / (TO - FROM)) * 100}%`;
export const LIVES = {
  replace_2030: { bars: [["", 2024, 2031], ["phase", 2031, 2036]] },
  sha1: { bars: [["", 2024, 2031]] },
  ended: { bars: [["over", 2024, 2024.9]], tag: "Replace now", red: true, tagAt: 2024.9 },
  on: { bars: [["on", 2024, TO]] },
};
export function Lifelines({ rows, caption, small }) {
  return (<figure className={`life ${small ? "small" : ""}`} style={{ "--y30": at(2031), "--y35": at(2036) }}>
    <div className="life-grid" role="table" aria-label="How long each algorithm may be used">
      <div /><div className="life-years" aria-hidden="true">{[2026, 2030, 2035].map((y) => <span key={y} className={y > 2026 ? "key" : ""} style={{ left: at(y === 2026 ? 2026 : y + 1) }}>{y === 2026 ? "2026" : `End of ${y}`}</span>)}</div>
      {rows.map((r) => { const life = LIVES[r.life]; return (<div key={r.name} role="row" style={{ display: "contents" }}>
        <div className="life-name" role="rowheader">{r.name}{r.note && <small>{r.note}</small>}</div>
        <div className="life-track" role="cell"><span className="visually-hidden">{{ replace_2030: "Deprecated after 2030, disallowed after 2035", sha1: "Ends after 2030", ended: "Replace now", on: "Approved, no end date" }[r.life]}</span>
          {life.bars.map(([kind, a, b]) => <i key={a} className={`life-bar ${kind}`} style={kind === "on" ? { left: 0 } : { left: at(a), width: `calc(${at(b)} - ${at(a)})` }} />)}
          {life.tag && <span aria-hidden="true" className={`life-tag ${life.red ? "red" : ""}`} style={{ left: at(life.tagAt) }}>{life.tag}</span>}</div></div>); })}
    </div>{caption && <figcaption>{caption}</figcaption>}</figure>);
}
