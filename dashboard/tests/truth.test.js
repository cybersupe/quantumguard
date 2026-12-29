import fs from "node:fs";
import path from "node:path";
import { PRODUCTION_API, apiOf, config, policy } from "../vercel.mjs";
import { expect, test } from "vitest";
import { day, INFO, counted, findingsCsv, nameOf, posture, relatedControls, scoreText } from "../src/lib.js";
import { META } from "../src/site/meta.js";
import { FIXES, languageOf } from "../src/Fix.jsx";
import { headline } from "../src/app/Pages.jsx";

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
  const csp = policy({});
  expect(csp).toContain("connect-src 'self' https://api.quantumguard.site ");
  expect(csp).not.toMatch(/script-src[^;]*unsafe/);
});

test("each environment may reach its own API and no other", () => {
  const connect = (e) => policy(e).match(/connect-src ([^;]*)/)[1].split(" ");
  const staging = { VITE_API_URL: "https://api-staging.quantumguard.site", VITE_STAGE: "staging", VITE_FIREBASE_PROJECT: "qg-staging" };
  expect(connect(staging)).toContain("https://api-staging.quantumguard.site");
  expect(connect(staging)).not.toContain(PRODUCTION_API);
  expect(policy(staging)).toContain("frame-src https://qg-staging.firebaseapp.com ");
  const strip = (e) => policy(e).replace(apiOf(e), "API").replace(/https:\/\/[\w-]+\.firebaseapp/, "PROJECT");
  expect(strip(staging)).toBe(strip({}));                                      // otherwise exactly the production rules
  expect(connect({ VERCEL_ENV: "preview" }).join()).not.toMatch(/quantumguard/); // an unconfigured preview has no API at all
  expect(apiOf({ VERCEL_ENV: "production" })).toBe(PRODUCTION_API);
  for (const bad of ["http://api.example.com", "https://a.example; script-src *", "https://a.example/x"]) expect(() => policy({ VITE_API_URL: bad })).toThrow();
  expect(fs.existsSync(path.join(root, "vercel.json"))).toBe(false);             // Vercel refuses two configuration files
  expect(config.headers[0].headers.map((h) => h.key)).toEqual(expect.arrayContaining(["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]));
});

test("every finding has advice on what to write instead, with examples that really change something", () => {
  expect(Object.keys(INFO).filter((id) => !FIXES[id])).toEqual([]);
  for (const [id, fix] of Object.entries(FIXES)) for (const pair of Object.values(fix.code).filter(Boolean)) { expect(pair.length, id).toBe(2); expect(pair[0]).not.toBe(pair[1]); }
  expect(languageOf("SHA1", ["a.rb", "src/Pay.java"])).toBe("java");
  expect(languageOf("RSA", ["a.py"])).toBeUndefined();                          // no example we have checked, so none is shown
});

test("the overview headline counts findings and never says safe", () => {
  expect(headline({ weak: 2, quantum: 5, code: 2 })).toEqual(["Two things to fix now.", "Five more to replace by the end of 2030."]);
  expect(headline({ weak: 1, quantum: 0, code: 1 })[0]).toBe("One thing to fix now.");
  expect(headline({ weak: 0, quantum: 1, code: 1 })[0]).toBe("One thing to replace by the end of 2030.");
  expect(headline({ weak: 0, quantum: 0, code: 1 })[1]).toMatch(/not proof/);
});

test("a due date is the same day in every country", () => {
  process.env.TZ = "America/New_York";
  expect(day("2026-01-05")).toMatch(/5/);
  expect(day(null)).toBe("");
});
