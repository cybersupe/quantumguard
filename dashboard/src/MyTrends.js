import React, { useEffect, useState } from "react";

// Trends from the signed-in person's own scans. No other data is shown here.
export const summarize = (scans) => {
  const scored = scans.filter((s) => Number.isFinite(s.score));
  const targets = {};
  scored.forEach((s) => (targets[s.target] = targets[s.target] || []).push(s));
  return {
    scans: scans.length,
    targets: Object.entries(targets).map(([target, list]) => {
      const byTime = [...list].sort((a, b) => a.time - b.time);
      const last = byTime[byTime.length - 1], previous = byTime[byTime.length - 2];
      return { target, scans: list.length, score: last.score, findings: last.findings, time: last.time,
        change: previous ? last.score - previous.score : null };
    }).sort((a, b) => a.score - b.score),
  };
};

export default function MyTrends({ C, Panel, signedIn, loadScans, onSignIn, onScan }) {
  const [state, setState] = useState({ status: "loading", scans: [] });
  useEffect(() => {
    if (!signedIn) return undefined;
    let current = true;
    setState({ status: "loading", scans: [] });
    loadScans().then((scans) => current && setState({ status: "ready", scans }))
      .catch(() => current && setState({ status: "error", scans: [] }));
    return () => { current = false; };
  }, [signedIn, loadScans]);

  const button = { marginTop: 14, padding: "9px 20px", borderRadius: 8, background: C.green, border: "none", color: "#04210f", fontWeight: 700, cursor: "pointer", fontSize: 13 };
  const message = (title, text, label, action) => (
    <div style={{ padding: 20 }}><Panel title="Your scan trends"><div style={{ textAlign: "center", padding: "28px 12px" }}>
      <div style={{ fontSize: 15, fontWeight: 600, color: C.text }}>{title}</div>
      <div style={{ fontSize: 13, color: C.textMid, marginTop: 6 }}>{text}</div>
      {label && <button style={button} onClick={action}>{label}</button>}
    </div></Panel></div>);

  if (!signedIn) return message("Sign in to see your trends", "Trends are built from your own scans, so we need to know which are yours.", "Sign in", onSignIn);
  if (state.status === "loading") return message("Loading your scans", "This can take up to a minute if the service was asleep.");
  if (state.status === "error") return message("Your scans could not be loaded", "Please reload the page to try again.");
  const { scans, targets } = summarize(state.scans);
  if (!targets.length) return message("No scans yet", "Run a scan while signed in and its score will appear here.", "Run a scan", onScan);

  const cell = { padding: "10px 12px", borderBottom: `1px solid ${C.panelBorder}`, fontSize: 13, color: C.textMid, textAlign: "left" };
  return (
    <div style={{ padding: 20 }}>
      <Panel title={`Latest score for each target: ${targets.length} from ${scans} scan${scans === 1 ? "" : "s"}`}>
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead><tr>{["Target", "Latest score", "Change", "Findings", "Last scan"].map((h) => <th key={h} style={{ ...cell, fontSize: 12, color: C.text }}>{h}</th>)}</tr></thead>
            <tbody>{targets.map((t) => (
              <tr key={t.target}>
                <td style={{ ...cell, color: C.text, wordBreak: "break-all" }}>{String(t.target).replace(/^https?:\/\/(github\.com\/)?/, "")}</td>
                <td style={cell}><strong style={{ color: C.text }}>{t.score}</strong>/100</td>
                <td style={cell}>{t.change === null ? "First scan" : t.change === 0 ? "No change" : `${t.change > 0 ? "+" : ""}${t.change}`}</td>
                <td style={cell}>{t.findings ?? "Not recorded"}</td>
                <td style={cell}>{new Date(t.time).toLocaleDateString()}</td>
              </tr>))}</tbody>
          </table>
        </div>
        <p style={{ fontSize: 12, color: C.textMid, marginTop: 12 }}>Lowest scores come first. Scores from before December 28, 2026 used older detection rules, so a drop can mean we now find more, not that the code got worse.</p>
      </Panel>
    </div>);
}
