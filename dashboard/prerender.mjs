// Writes each public page as real HTML, so search engines and slow phones get the text without running code.
import fs from "node:fs";
import path from "node:path";
import { writeFor } from "./cloudflare.mjs";
import { siteConfig } from "./site.config.mjs";
import { META, render } from "./build-ssr/server.js";

const SITE = siteConfig(process.env).site, template = fs.readFileSync("build/index.html", "utf8");
const esc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
const head = (url, title, text, index = true) => `<title>${esc(title)}</title>
    <meta name="description" content="${esc(text)}" />${index ? `
    <link rel="canonical" href="${SITE}${url}" />
    <meta property="og:type" content="website" /><meta property="og:site_name" content="QuantumGuard" />
    <meta property="og:url" content="${SITE}${url}" /><meta property="og:title" content="${esc(title)}" /><meta property="og:description" content="${esc(text)}" />
    <meta property="og:image" content="${SITE}/og-image.png" /><meta name="twitter:card" content="summary_large_image" />` : `
    <meta name="robots" content="noindex" />`}`;
const make = (h, body) => template.replace(/<!--head-->[\s\S]*<!--\/head-->/, () => h).replace("<!--app-->", () => body);

// Everything that is not a public page starts from this empty shell
fs.writeFileSync("build/shell.html", make(head("", "QuantumGuard", "", false), ""));
for (const [url, [title, text]] of Object.entries(META)) {
  const file = path.join("build", url === "/" ? "index.html" : `${url}.html`);
  fs.writeFileSync(file, make(head(url, title, text), render(url)));
}
fs.writeFileSync("build/sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${Object.keys(META).map((u) => `  <url><loc>${SITE}${u}</loc></url>`).join("\n")}\n</urlset>\n`);
fs.writeFileSync("build/robots.txt", `User-agent: *\nAllow: /\nDisallow: /app\n\nSitemap: ${SITE}/sitemap.xml\n`);
if (process.env.CF_PAGES || process.env.SITE_HOST === "cloudflare") writeFor("build", process.env);
fs.rmSync("build-ssr", { recursive: true });
console.log(`${Object.keys(META).length} pages written`);
