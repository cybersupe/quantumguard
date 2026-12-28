import fs from "fs";
import path from "path";
import demo from "./demoResult.json";
import { countFamilies, posture, reviewControls, toCsv } from "./assessment";
import { PAGES, pageFromPath, pathForPage } from "./routes";
import { summarize } from "./MyTrends";

const read = (...p) => fs.readFileSync(path.join(__dirname, ...p), "utf8");
const app = read("App.js");
const pages = ["about", "privacy", "terms", "sla", "index"].map((f) => read("..", "public", `${f}.html`)).join("\n");

test("the site makes no claim we cannot support", () => {
  const banned = [/quantum[- ]safe"/i, /"(NON-|PARTIALLY )?COMPLIANT"/, /PQC-READY/, /94\.1%/, /200\+ repositories/, /world's first/i,
    /99\.9+%/, /GraphQL/, /ServiceNow/, /Customer Stories/, /all QuantumGuard users/, /WebGoat/i, /AI-powered/i, /EIN \d/, /Employee \d/,
    /CRYSTALS/, /status:"FAIL"/];
  expect(banned.filter((b) => b.test(app.replace(/enterprise:"99\.99%"|"SLA 99\.99%"/g, "")) || b.test(pages)).map(String)).toEqual([]);
});

test("the scan screen shows no invented progress or findings", () => {
  expect(app).not.toMatch(/Math\.random/);
  expect(app).not.toMatch(/SCAN_LOG_PHASES|keypair\.js:14 *"? *\}/);
});

test("risk wording follows the findings, not the score", () => {
  expect(posture([])).toBe("No known risks matched");
  expect(posture([{ vulnerability: "RSA", confidence: "MEDIUM" }])).toMatch(/^Quantum-vulnerable/);
  expect(posture([{ vulnerability: "MD5", confidence: "HIGH" }])).toBe("Weak cryptography found");
  expect(posture([{ vulnerability: "RSA", confidence: "LOW" }])).toMatch(/low-confidence/);
});

test("weak hashes are counted as hashes", () => {
  const rows = countFamilies([{ vulnerability: "MD5" }, { vulnerability: "SHA1" }, { vulnerability: "NEW_RULE" }]);
  expect(rows.find((r) => r.id === "hash").count).toBe(2);
  expect(rows.find((r) => r.id === "tls").count).toBe(0);
  expect(rows.find((r) => r.id === "other").count).toBe(1);
});

test("controls never pass or fail", () => {
  expect(new Set(reviewControls(demo.findings).map((c) => c.status))).toEqual(new Set(["REVIEW", "NO FINDINGS"].filter((s) => reviewControls(demo.findings).some((c) => c.status === s))));
  expect(reviewControls([]).every((c) => c.status === "NO FINDINGS")).toBe(true);
});

test("every page has its own address and every menu target exists", () => {
  const paths = Object.keys(PAGES).map(pathForPage);
  expect(new Set(paths).size).toBe(paths.length);
  Object.keys(PAGES).forEach((p) => expect(pageFromPath(pathForPage(p))).toBe(p));
  expect(pageFromPath("/scanner/")).toBe("scan");
  expect(pageFromPath("/nothing")).toBeNull();
  const targets = [...app.match(/const NAV_MAP = \{[^}]*\}/)[0].matchAll(/:"(\w+)"/g)].map((m) => m[1]);
  targets.forEach((t) => expect(PAGES[t]).toBeDefined());
  [...read("..", "public", "sitemap.xml").matchAll(/quantumguard\.site([^<]*)</g)].forEach(([, p]) => expect(pageFromPath(p)).not.toBeNull());
});

test("trends compare a target only with itself", () => {
  const { targets } = summarize([{ target: "a", score: 50, time: 1 }, { target: "b", score: 90, time: 2 }, { target: "a", score: 70, time: 3 }]);
  expect(targets.find((t) => t.target === "a").change).toBe(20);
  expect(targets.find((t) => t.target === "b").change).toBeNull();
});

test("scanned code cannot run as a spreadsheet formula", () => {
  expect(toCsv(["Code", "Line"], [['=HYPERLINK("http://x","y")', 3], ["a\nb", -1]]))
    .toBe('"Code","Line"\r\n"\'=HYPERLINK(""http://x"",""y"")","3"\r\n"a b","-1"');
});
