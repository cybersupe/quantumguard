import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { FixPanel, Pick } from "../Fix.jsx";
import { isQuantum } from "../lib.js";
import { Lifelines } from "../ui.jsx";

const ROWS = [
  { name: "MD5", note: "Hash", life: "ended" },
  { name: "SHA-1", note: "Hash", life: "sha1" },
  { name: "RSA", note: "Encryption, signatures", life: "replace_2030" },
  { name: "ECDSA, ECDH", note: "Signatures, key exchange", life: "replace_2030" },
  { name: "ML-KEM", note: "Key exchange, FIPS 203", life: "on" },
  { name: "ML-DSA", note: "Signatures, FIPS 204", life: "on" },
];

export function StartScan({ light }) {
  const [target, setTarget] = useState("");
  const go = useNavigate();
  return (<form onSubmit={(e) => { e.preventDefault(); go(`/app/scan?check=domain&target=${encodeURIComponent(target)}`); }} style={{ maxWidth: 520 }}>
    <label htmlFor="domain">Your domain</label>
    <div className="row" style={{ flexWrap: "nowrap" }}><input id="domain" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="example.com" required autoComplete="off" /><button className="btn nowrap">Check TLS</button></div>
    <p className={`hint ${light ? "quiet" : ""}`}>Shows whether a connection to your site uses post-quantum key exchange. No account needed.</p>
  </form>);
}

const SHOWN = ["SHA1", "ECB_MODE", "RSA", "ECC", "SHA256_SIGNED"].map((id) => ({ id, now: !isQuantum(id), when: isQuantum(id) ? "By end of 2030" : "Fix now" }));
function TryFixes() {
  const [id, setId] = useState("SHA1");
  return <div className="fixer" style={{ marginBottom: 0 }}><Pick title="Examples" items={SHOWN} value={id} onPick={setId} /><FixPanel id={id} files={["Example.java"]} /></div>;
}

export default function Home() {
  return (<>
    <section className="hero"><div className="wrap">
      <h1 style={{ maxWidth: "17ch" }}>Your encryption has an end date. Find it before 2030.</h1>
      <p className="lead">NIST is retiring RSA and elliptic-curve cryptography. QuantumGuard shows where your code and domains still rely on them, and helps you replace them in order.</p>
      <div className="row" style={{ marginBottom: "3.25rem" }}><Link className="btn" to="/app/scan">Scan a repository</Link><Link className="btn plain" to="/demo">See the demo</Link></div>
      <Lifelines rows={ROWS} caption={<>Solid: in use today. Striped: deprecated, then disallowed after 2035. Dates are from <a href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547</a> and NIST's SHA-1 retirement plan. They bind US federal systems, and many buyers and regulators follow them.</>} />
    </div></section>
    <section className="band" style={{ paddingBottom: 0 }}><div className="wrap"><h2>It shows the fix, not only the problem</h2><p className="quiet" style={{ marginBottom: "1.75rem" }}>Pick an example. In your dashboard you also see each file and line where it was found.</p><TryFixes /></div></section>
    <section className="band"><div className="wrap split">
      <div><h2>Most teams cannot say where their cryptography is</h2><p className="quiet">It sits in old helpers, libraries, certificates and settings. You cannot plan a replacement for something you have not found.</p></div>
      <div className="two ruled">
        <div><h3>Code</h3><p>Finds risky algorithms by file and line in Python, JavaScript, TypeScript, Java, Go, Rust, C and C++.</p></div>
        <div><h3>Domains</h3><p>Checks TLS version, cipher and certificate, and completes a connection to see whether it uses post-quantum key exchange.</p></div>
        <div><h3>Dependencies</h3><p>Flags libraries built on algorithms that need replacing.</p></div>
        <div><h3>What is already fine</h3><p>Lists the good cryptography too, so your inventory shows both sides.</p></div>
      </div>
    </div></section>
    <section className="band fog"><div className="wrap">
      <h2>From first scan to finished migration</h2>
      <ol className="three ruled" style={{ listStyle: "none", padding: 0, maxWidth: "none", margin: "2rem 0 0" }}>
        <li><h3>1. Find</h3><p>Scan a repository, a ZIP file or a domain. Each finding shows the place, how sure we are, and what replaces it.</p></li>
        <li style={{ marginTop: 0 }}><h3>2. Plan</h3><p>Turn findings into tasks with an owner and a date. Tasks show how many uses are left in the newest scan.</p></li>
        <li style={{ marginTop: 0 }}><h3>3. Watch</h3><p>Prove you control a domain or repository and we check it daily or weekly. You hear about new findings, TLS changes and certificates about to expire.</p></li>
      </ol>
    </div></section>
    <section className="band"><div className="wrap split">
      <div><h2>Honest results</h2></div>
      <div><p>A scanner that says "safe" is guessing. QuantumGuard reports what its rules matched, with a confidence level, and tells you what it cannot see.</p>
        <ul><li>A high score means few rules matched. It is not proof that code is safe.</li><li>Reports list the NIST controls your findings relate to. They are not a compliance certificate.</li><li>The scanner is open source, and our <a href="https://github.com/cybersupe/quantumguard/blob/main/docs/ACCURACY.md">accuracy tests</a> are public, including what we miss.</li></ul>
        <p><Link to="/security">How we handle your code</Link></p></div>
    </div></section>
    <section className="band ink"><div className="wrap split"><div><h2>Start with one domain</h2><p className="quiet">It takes a few seconds, and it is the check that says most about traffic recorded today.</p></div><StartScan light /></div></section>
  </>);
}
