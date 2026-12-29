// How Vercel builds and serves the site. Written as code so that the Content Security Policy always allows exactly the
// API this build talks to: production, staging and local tests get the same rules, each with its own address.
// Only one Vercel configuration file may exist, so there is no vercel.json.

import { apiOf, PRODUCTION_API, redirectsFrom, siteConfig } from "./site.config.mjs";

const env = process.env;
export { apiOf, PRODUCTION_API };

export function policy(e) {
  const { api, sites, firebase } = siteConfig(e), apis = [...new Set([api, ...sites.map((s) => s.api)])];
  return Object.entries({
    "default-src": "'self'",
    "script-src": "'self' https://apis.google.com",
    "style-src": "'self' 'unsafe-inline'",
    "img-src": "'self' data: https://*.googleusercontent.com",
    "font-src": "'self'",
    "connect-src": ["'self'", ...apis, "https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com"].filter(Boolean).join(" "),
    "frame-src": `https://${firebase.domain} https://accounts.google.com`,
    "frame-ancestors": "'none'", "base-uri": "'self'", "form-action": "'self'", "object-src": "'none'",
  }).map(([k, v]) => `${k} ${v}`).join("; ");
}

export const config = {
  framework: "vite",
  buildCommand: "npm run build",
  outputDirectory: "build",
  cleanUrls: true,
  redirects: [
    ...redirectsFrom(env),
    { source: "/scanner", destination: "/app/scan" },
    { source: "/tls", destination: "/app/scan?check=domain" },
    { source: "/agility", destination: "/app/scan?check=agility" },
    { source: "/risk", destination: "/app/scan" },
    { source: "/history", destination: "/app/scans" },
    { source: "/organization", destination: "/app/team" },
    { source: "/migration", destination: "/app/plan" },
    { source: "/analytics", destination: "/app" },
    { source: "/billing", destination: "/app/settings" },
    { source: "/sample-report", destination: "/demo" },
    { source: "/disclaimer", destination: "/terms" },
    { source: "/sla", destination: "/docs" },
    { source: "/onboarding", destination: "/careers" },
  ],
  rewrites: [{ source: "/((?!assets/).*)", destination: "/shell" }],
  headers: [
    {
      source: "/(.*)",
      headers: [
        { key: "Content-Security-Policy", value: policy(env) },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
        { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ...(env.VITE_STAGE === "staging" || env.VERCEL_ENV === "preview" ? [{ key: "X-Robots-Tag", value: "noindex" }] : []),
      ],
    },
    { source: "/assets/(.*)", headers: [{ key: "Cache-Control", value: "public, max-age=31536000, immutable" }] },
  ],
};
