// What a scan result does and does not show. Every label about risk or compliance comes from here,
// so no page can claim more than the scanner found.

const FAMILY = {
  RSA: "public-key", ECC: "public-key", ECC_MODERN: "public-key", DH: "public-key", DSA: "public-key",
  SHA256_SIGNED: "public-key", WEAK_KEY_SIZE: "public-key",
  MD4: "hash", MD5: "hash", SHA1: "hash",
  RC4: "cipher", DES: "cipher", BLOWFISH: "cipher", ECB_MODE: "cipher",
  WEAK_TLS: "tls",
  HARDCODED_SECRET: "secrets", WEAK_RANDOM: "secrets", JWT_NONE_ALG: "secrets",
};

export const FAMILIES = [
  ["public-key", "Quantum-vulnerable public keys"],
  ["hash", "Weak hashes"],
  ["cipher", "Weak encryption"],
  ["tls", "TLS settings"],
  ["secrets", "Secrets and tokens"],
];

export const familyOf = (name) => FAMILY[name] || "other";

export const countFamilies = (findings = []) => {
  const rows = FAMILIES.map(([id, label]) => ({ id, label, count: findings.filter((f) => familyOf(f.vulnerability) === id).length }));
  const other = findings.filter((f) => familyOf(f.vulnerability) === "other").length;
  return other ? [...rows, { id: "other", label: "Other", count: other }] : rows;
};

// Never "safe" or "compliant": a pattern scan can only show what it found.
export const posture = (findings = []) => {
  const sure = findings.filter((f) => f.confidence !== "LOW" && !f.is_library_file);
  if (sure.some((f) => familyOf(f.vulnerability) === "public-key")) return "Quantum-vulnerable cryptography found";
  if (sure.length) return "Weak cryptography found";
  if (findings.length) return "Only low-confidence matches to review";
  return "No known risks matched";
};

const CONTROLS = [
  { id: "SC-12", name: "Cryptographic Key Establishment and Management", families: ["public-key"] },
  { id: "SC-13", name: "Cryptographic Protection", families: ["public-key", "hash", "cipher"] },
  { id: "SC-8", name: "Transmission Confidentiality and Integrity", families: ["tls"] },
  { id: "IA-5", name: "Authenticator Management", families: ["secrets"] },
];

export const CONTROL_NOTE = "Shows which NIST SP 800-53 Rev 5 controls these findings relate to. It is not a compliance assessment: "
  + "a control can only be assessed by reviewing your whole system.";

export const reviewControls = (findings = []) => CONTROLS.map((c) => {
  const related = findings.filter((f) => c.families.includes(familyOf(f.vulnerability)));
  return { id: c.id, name: c.name, count: related.length, algorithms: [...new Set(related.map((f) => f.vulnerability))],
    status: related.length ? "REVIEW" : "NO FINDINGS" };
});

// Scanned code is untrusted. A cell starting with = + - @ would run as a formula in Excel or Sheets.
const csvCell = (value) => {
  const text = String(value ?? "").replace(/[\r\n]+/g, " ");
  const safe = typeof value !== "number" && /^\s*[=+\-@\t]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
};
export const toCsv = (header, rows) => [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n");
