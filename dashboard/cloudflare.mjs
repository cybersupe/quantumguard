// The same rules as vercel.mjs, written the way Cloudflare Pages reads them: _headers, _redirects and 404.html.
// Runs at the end of the build at Cloudflare (which sets CF_PAGES), or with SITE_HOST=cloudflare. See docs/CLOUDFLARE.md.
import fs from "node:fs";
import path from "node:path";
import { config } from "./vercel.mjs";

// Pages that exist only in the browser. Every other unknown address gets the "not found" page with status 404.
export const APP = ["/sign-in", "/register", "/forgot-password", "/reset-password", "/verify-email", "/demo", "/app", "/app/*"];

export function files(e, rules = config) {
  // Cloudflare cannot match a host name in _redirects
  if (e.RETIRED_SITES) throw new Error("On Cloudflare, send retired domains on with a Bulk Redirect and leave RETIRED_SITES empty. See docs/CLOUDFLARE.md");
  const redirects = [...rules.redirects.map((r) => `${r.source} ${r.destination} ${r.permanent ? 308 : 307}`), ...APP.map((p) => `${p} /shell 200`)];
  // Pages lets every website read the files by script unless told not to ("! name" removes a header)
  const headers = rules.headers.map((h) => [h.source.replace("(.*)", "*"), ...(h.source === "/(.*)" ? ["  ! Access-Control-Allow-Origin"] : []), ...h.headers.map((x) => `  ${x.key}: ${x.value}`)].join("\n"));
  const long = [...redirects, ...headers.join("\n").split("\n")].find((line) => line.length > 1900);     // Cloudflare ignores lines over 2,000 characters
  if (long) throw new Error(`Too long for Cloudflare: ${long.slice(0, 60)}`);
  return { _redirects: redirects.join("\n") + "\n", _headers: headers.join("\n\n") + "\n" };
}

export function writeFor(folder, e) {
  for (const [name, text] of Object.entries(files(e))) fs.writeFileSync(path.join(folder, name), text);
  fs.copyFileSync(path.join(folder, "shell.html"), path.join(folder, "404.html"));
  console.log("Cloudflare rules written");
}
