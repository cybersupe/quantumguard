import fs from "node:fs";
import { expect, test } from "vitest";
import { APP, files } from "../cloudflare.mjs";
import { config, policy } from "../vercel.mjs";
import { apiOf, isPreview, redirectsFrom, siteConfig } from "../site.config.mjs";
import { apiFor } from "../src/config.jsx";

const two = { VITE_SITES: "https://qg.new.example=https://api.new.example, https://quantumguard.site=https://api.quantumguard.site", VITE_MAIL_DOMAIN: "new.example", VITE_BRAND_NAME: "New Name", VITE_COMPANY_NAME: "New LLC" };

test("without settings the addresses stay as they are", () => {
  const c = siteConfig({});
  expect([c.site, c.api, c.mail.support, c.company, c.hosts]).toEqual(["https://quantumguard.site", "https://api.quantumguard.site", "support@quantumguard.site", "Mangsri QuantumGuard LLC", ["quantumguard.site"]]);
});

test("one build serves the old and the new domain, each with the API under its own name", () => {
  const c = siteConfig(two);
  expect([c.site, c.mail.privacy, c.brand, c.company]).toEqual(["https://qg.new.example", "privacy@new.example", "New Name", "New LLC"]);
  expect(apiFor("https://qg.new.example", c)).toBe("https://api.new.example");
  expect(apiFor("https://quantumguard.site", c)).toBe("https://api.quantumguard.site");
  expect(apiFor("https://www.quantumguard.site", c)).toBe("https://api.quantumguard.site");
  expect(apiFor("https://other.example", c)).toBe("https://api.new.example");
  expect(policy(two)).toMatch(/connect-src 'self' https:\/\/api\.new\.example https:\/\/api\.quantumguard\.site /);
});

test("a preview or a local build never reaches production by accident", () => {
  expect(apiOf({ ...two, VERCEL_ENV: "preview" })).toBe("");
  expect(siteConfig({ ...two, VERCEL_ENV: "preview" }).sites).toEqual([]);
  expect(siteConfig({ ...two, VITE_API_URL: "http://127.0.0.1:8099" }).sites).toEqual([]);
  expect(policy({ ...two, VERCEL_ENV: "preview" })).not.toMatch(/api\.(new|quantumguard)/);
});

test("the old address leads to the same page on the new one", () => {
  expect(redirectsFrom({ ...two, RETIRED_SITES: "quantumguard.site, www.quantumguard.site" }).map((r) => [r.has[0].value, r.destination, r.permanent])).toEqual([["quantumguard.site", "https://qg.new.example/:path*", false], ["www.quantumguard.site", "https://qg.new.example/:path*", false]]);
  expect(redirectsFrom({ ...two, RETIRED_SITES: "quantumguard.site", RETIRED_FOR_GOOD: "true" })[0].permanent).toBe(true);
  expect(redirectsFrom({})).toEqual([]);
  expect(() => redirectsFrom({ RETIRED_SITES: "quantumguard.site" })).toThrow(/main site/);        // would send everyone round in circles
});

test("a mistyped address stops the build", () => {
  for (const bad of ["qg.new.example=https://api.new.example", "https://a.example/x=https://api.a.example", "http://a.example=https://api.a.example", "https://a.example"]) expect(() => siteConfig({ VITE_SITES: bad })).toThrow();
});

test("Cloudflare gets the same redirects and headers as Vercel", () => {
  const { _headers, _redirects } = files({});
  for (const r of config.redirects) expect(_redirects).toContain(`${r.source} ${r.destination} 307\n`);
  for (const h of config.headers.flatMap((x) => x.headers)) expect(_headers).toContain(`  ${h.key}: ${h.value}\n`);
  expect(_redirects).not.toMatch(/^\/\* /m);          // would swallow every file
  expect(() => files({ RETIRED_SITES: "old.example" })).toThrow(/Bulk Redirect/);
});

test("every page that exists only in the browser is known to Cloudflare", async () => {
  const { META } = await import("../src/site/meta.js"), app = fs.readFileSync(new URL("../src/App.jsx", import.meta.url), "utf8");
  const top = [...app.split("<Route path=\"app\"")[0].matchAll(/<Route path="([a-z-]+)"/g)].map((m) => `/${m[1]}`);
  expect(top.length).toBeGreaterThan(15);
  expect(top.filter((p) => !META[p] && !APP.includes(p))).toEqual([]);
});

test("a branch at Cloudflare is a preview, the main branch is not", () => {
  expect([isPreview({}), isPreview({ CF_PAGES: "1", CF_PAGES_BRANCH: "main" }), isPreview({ CF_PAGES: "1", CF_PAGES_BRANCH: "v4/x" }), isPreview({ CF_PAGES: "1", CF_PAGES_BRANCH: "staging", PRODUCTION_BRANCH: "staging" })]).toEqual([false, false, true, false]);
  expect(apiOf({ CF_PAGES: "1", CF_PAGES_BRANCH: "v4/x" })).toBe("");
});
