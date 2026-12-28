import fs from "fs";
import path from "path";

const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
  const full = path.join(dir, entry.name);
  return entry.isDirectory() ? walk(full) : [full];
});
const sources = ["src", "public"].flatMap((d) => walk(path.join(__dirname, "..", d)))
  .filter((f) => /\.(js|html)$/.test(f) && !f.endsWith(".test.js"));
const app = fs.readFileSync(path.join(__dirname, "App.js"), "utf8");

test("no shared API key or server secret ships to the browser", () => {
  const secret = /quantumguard-secret|x-api-key["']?\s*:|sk_(live|test)_|whsec_|BEGIN (RSA |EC )?PRIVATE KEY/;
  expect(sources.filter((f) => secret.test(fs.readFileSync(f, "utf8")))).toEqual([]);
});

test("billing calls identify the account by token, never by a user id in the body", () => {
  expect(app).not.toMatch(/user_id\s*:/);
  for (const route of ["create-checkout-session", "customer-portal", "billing-info", "refresh-plan"]) {
    const calls = app.split(`/${route}\``).slice(1);
    const before = app.split(`/${route}\``).slice(0, -1);
    expect(calls.length).toBeGreaterThan(0);
    calls.forEach((after, i) =>
      expect(before[i].slice(-80) + after.slice(0, 200)).toMatch(/accountHeaders\(jwtToken\)/));
  }
});

test("the site does not advertise certifications or features that do not exist", () => {
  expect(sources.filter((f) => /SOC ?2|SAML|\bSSO\b|FedRAMP/.test(fs.readFileSync(f, "utf8")))).toEqual([]);
});
