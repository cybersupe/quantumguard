import fs from "node:fs";
import path from "node:path";
import { expect, test } from "vitest";
import { INFO, counted, findingsCsv, nameOf, posture, relatedControls, scoreText } from "../src/lib.js";
import { META } from "../src/site/meta.js";

const root = path.resolve(import.meta.dirname, "..");
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);
const source = walk(path.join(root, "src")).map((f) => [f, fs.readFileSync(f, "utf8")]);

test("the site makes no claim we cannot support", () => {
  const banned = [/quantum[- ]safe/i, /COMPLIANT/, /\d\d(\.\d)?% (accura|uptime)/i, /world's first/i, /SOC ?2/, /FedRAMP/, /HIPAA/, /CRYSTALS/, /AI-powered/i, /emailjs/i, /Math\.random/, /trusted by/i];
  expect(source.flatMap(([f, text]) => banned.filter((b) => b.test(text)).map((b) => `${path.basename(f)} ${b}`))).toEqual([]);
});

test("no secret ships to the browser", () => {
  const secret = /sk_(live|test)_|whsec_|BEGIN (RSA |EC )?PRIVATE KEY|ZOHO_|JWT_SECRET/;
  expect(source.filter(([, text]) => secret.test(text))).toEqual([]);
});

test("wording follows the findings, not the score", () => {
  expect(posture([])).toMatch(/not proof/);
  expect(posture([{ vulnerability: "RSA", confidence: "MEDIUM" }])).toMatch(/^1 use of cryptography that quantum/);
  expect(posture([{ vulnerability: "MD5", confidence: "HIGH" }])).toMatch(/^Weak/);
  expect(posture([], false)).toMatch(/some were not read/);
  expect(scoreText(100, false)).toBe("At most 100");
  expect(scoreText(100, null)).toBe(100);
  expect(posture([{ vulnerability: "RSA", confidence: "LOW" }])).toMatch(/low-confidence/);
  expect(counted([{ vulnerability: "RSA", confidence: "HIGH", is_library_file: true }])).toEqual([]);
});

test("every finding the scanner can make has a plain name and explanation", () => {
  const rules = fs.readFileSync(path.join(root, "../scanner/patterns.py"), "utf8");
  const names = [...rules.matchAll(/^ {4}"([A-Z0-9_]+)": \{/gm)].map((m) => m[1].replace(/_(GO|RUST|C)$/, "")).filter((n) => !["WEAK_SSL", "RAND"].includes(n));
  expect([...new Set(names)].filter((n) => !INFO[n])).toEqual([]);
  expect(names.length).toBeGreaterThan(17);
});

test("controls count findings and never pass or fail", () => {
  expect(relatedControls([{ vulnerability: "RSA", confidence: "HIGH" }]).map((c) => [c.id, c.count])).toEqual([["SC-12", 1], ["SC-13", 1], ["SC-8", 0], ["IA-5", 0]]);
});

test("scanned names cannot run as spreadsheet formulas", () => {
  expect(findingsCsv([{ severity: "HIGH", confidence: "HIGH", vulnerability: "MD5", file: '=HYPERLINK("x")', line: 3 }])).toContain(`"'=HYPERLINK(""x"")","3"`);
  expect(nameOf("NEW_RULE")).toBe("NEW_RULE");
});

test("each public page has its own title and description, and security headers allow what we use", () => {
  const all = Object.values(META);
  expect(new Set(all.map(([t]) => t)).size).toBe(all.length);
  all.forEach(([title, text]) => { expect(title.length).toBeLessThan(75); expect(text.length).toBeLessThan(170); });
  const csp = JSON.parse(fs.readFileSync(path.join(root, "vercel.json"))).headers[0].headers[0].value;
  expect(csp).toContain("https://quantumguard-api.onrender.com");
  expect(csp).not.toMatch(/script-src[^;]*unsafe/);
});
