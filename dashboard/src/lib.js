// API calls and the signed-in session.
import { apiFor, SITE } from "./config.jsx";
export const API = typeof window === "undefined" ? SITE.api : apiFor(window.location.origin);
const KEY = "qg.signed-in";

// The session itself is in a cookie that no script can read, ours included. This is only a note that there may be
// one, so that visitors who never signed in do not wake the service.
const note = { get: () => { try { localStorage.removeItem("qg.session"); return localStorage.getItem(KEY) === "1"; } catch { return false; } },
  set: (on) => { try { if (on) localStorage.setItem(KEY, "1"); else localStorage.removeItem(KEY); } catch { /* private browsing */ } } };
let signedIn = typeof window === "undefined" ? false : note.get();
const listeners = new Set();
export const isSignedIn = () => signedIn;
export const onSignedIn = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };
export const setSignedIn = (on) => { signedIn = on; note.set(on); listeners.forEach((fn) => fn(on)); };

// Sensitive steps ask again who is there. The dialog in ui.jsx registers itself here.
let confirmIdentity = null;
export const onConfirmIdentity = (fn) => { confirmIdentity = fn; return () => { confirmIdentity = null; }; };

export class ApiError extends Error { constructor(message, status) { super(message); this.status = status; } }

export async function call(path, { method = "GET", body, form, signal } = {}) {
  if (!API) throw new ApiError("This preview of the site is not connected to a service.", 0);
  const headers = { "X-QG-Client": "web", ...(body && { "Content-Type": "application/json" }) };
  let res;
  try {
    res = await fetch(API + path, { method, headers, credentials: "include", body: form || (body && JSON.stringify(body)), signal });
  } catch (e) {
    if (e.name === "AbortError") throw e;
    throw new ApiError("We could not reach the service. It may be waking up, which takes up to a minute. Try again shortly.", 0);
  }
  const data = await res.json().catch(() => null);
  if (res.ok) return data;
  if (res.status === 403 && data?.reauth && confirmIdentity) {
    if (await confirmIdentity()) return call(path, { method, body, form, signal });
    throw new ApiError("Nothing was changed, because you did not confirm that it is you.", 403);
  }
  if (res.status === 401 && signedIn && !path.startsWith("/auth/mfa") && !path.startsWith("/auth/google")) setSignedIn(false);
  const detail = typeof data?.detail === "string" ? data.detail : null;
  if (res.status === 429 && !detail) throw new ApiError("You have reached the limit for now. Please try again later.", 429);
  if (res.status === 422) throw new ApiError("Something in the form is not right. Check it and try again.", 422);
  throw new ApiError(detail || "The service had a problem. Please try again in a moment.", res.status);
}

// A date without a time is that day everywhere. Read as UTC it would show the day before in America.
const local = (value) => new Date(/^\d{4}-\d\d-\d\d$/.test(value) ? `${value}T00:00` : value);
export const day = (value) => value ? local(value).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";
export const when = (value) => value ? new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
export const plural = (n, word, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;

export function download(name, type, text) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// Scanned code is untrusted. A cell starting with = + - @ would run as a formula in Excel or Sheets.
const cell = (value) => {
  const text = String(value ?? "").replace(/[\r\n]+/g, " ");
  return `"${(typeof value !== "number" && /^\s*[=+\-@\t]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
};
export const toCsv = (header, rows) => [header, ...rows].map((row) => row.map(cell).join(",")).join("\r\n");
export const findingsCsv = (findings) => toCsv(["Severity", "Confidence", "Finding", "File", "Line", "Replacement"],
  findings.map((f) => [f.severity, f.confidence, nameOf(f.vulnerability), f.file, f.line, f.replacement]));

// ── What a result does and does not show ─────────────────────
// Every label about risk comes from here, so no page can claim more than the scanner found.
export const INFO = {
  RSA: ["RSA", "quantum", "Encryption and signatures. A large quantum computer would break it at any key size."],
  ECC: ["Elliptic curves (ECDSA, ECDH)", "quantum", "Signatures and key exchange. A large quantum computer would break them."],
  ECC_MODERN: ["Curve25519 and Curve448", "quantum", "Strong today, but a large quantum computer would break every elliptic curve."],
  DH: ["Diffie-Hellman", "quantum", "Key exchange. Traffic recorded today could be read once a large quantum computer exists."],
  DSA: ["DSA", "quantum", "An old signature method. NIST already allows it only for checking old signatures."],
  SHA256_SIGNED: ["RSA or ECDSA signatures", "quantum", "The hash is fine. The signature is what a quantum computer would break."],
  WEAK_KEY_SIZE: ["Short RSA key", "now", "Too short even for ordinary computers."],
  MD5: ["MD5", "now", "Two files with the same MD5 can be made in seconds, so it cannot protect integrity or signatures."],
  MD4: ["MD4", "now", "Broken for decades."],
  SHA1: ["SHA-1", "now", "Collisions have been made in practice. NIST ends its use by December 31, 2030."],
  RC4: ["RC4", "now", "A broken cipher that leaks information about the data."],
  DES: ["DES or Triple DES", "now", "Too weak. NIST stopped allowing Triple DES for encryption after 2023."],
  BLOWFISH: ["Blowfish", "now", "Its small block size makes it unsafe for large amounts of data."],
  RC2: ["RC2", "now", "An old cipher with a small block size and known attacks."],
  IDEA: ["IDEA", "now", "An old cipher whose small block size makes it unsafe for large amounts of data."],
  MD2: ["MD2", "now", "Broken for decades."],
  ECB_MODE: ["ECB mode", "now", "Equal blocks of data look equal after encryption, so patterns show through."],
  WEAK_TLS: ["Weak TLS setting", "now", "An old protocol version is allowed, or certificates are not checked."],
  HARDCODED_SECRET: ["Secret in the code", "now", "Anyone who can read the code can use it. Replace the secret, then store it elsewhere."],
  WEAK_RANDOM: ["Predictable random numbers", "now", "Fine for games, not for tokens or keys."],
  JWT_NONE_ALG: ["Token signature not checked", "now", "Someone could make their own token and be let in."],
};
export const nameOf = (id) => INFO[id]?.[0] || id;
export const isQuantum = (id) => INFO[id]?.[1] === "quantum";
export const counted = (findings = []) => findings.filter((f) => f.confidence !== "LOW" && !f.is_library_file);
/* What was not read could only lower a score */
export const scoreText = (score, complete) => complete === false ? `At most ${score}` : score;
export const posture = (findings = [], complete = true) => {
  const sure = counted(findings);
  const quantum = sure.filter((f) => isQuantum(f.vulnerability)).length;
  if (quantum) return `${plural(quantum, "use")} of cryptography that quantum computers could break`;
  if (sure.length) return "Weak cryptography found, none of it quantum-specific";
  if (!findings.length && !complete) return "Nothing matched in the files we could read, and some were not read";
  return findings.length ? "Only low-confidence matches to look at" : "No known risks matched. This is not proof that none exist";
};
export const PQC = { negotiated: "Verified", capable: "Offered, not verified", supported: "Offered, not verified", not_supported: "No", unknown: "Could not tell" };

const CONTROLS = [
  ["SC-12", "Cryptographic key establishment and management", (f) => isQuantum(f)],
  ["SC-13", "Cryptographic protection", (f) => isQuantum(f) || ["MD2", "MD4", "MD5", "SHA1", "RC2", "RC4", "DES", "IDEA", "BLOWFISH", "ECB_MODE"].includes(f)],
  ["SC-8", "Transmission confidentiality and integrity", (f) => f === "WEAK_TLS"],
  ["IA-5", "Authenticator management", (f) => ["HARDCODED_SECRET", "JWT_NONE_ALG", "WEAK_RANDOM"].includes(f)],
];
export const relatedControls = (findings) => CONTROLS.map(([id, name, match]) => ({ id, name, count: counted(findings).filter((f) => match(f.vulnerability)).length }));
