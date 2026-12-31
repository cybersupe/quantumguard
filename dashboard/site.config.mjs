// Names and addresses that change with the domain or the company. Pages take them from here, never from their own text.
// Set them as environment variables where the site is built. During a move, VITE_SITES lists every site with its API:
//   VITE_SITES="https://new.example=https://api.new.example, https://old.example=https://api.old.example"
// The first one is the main site. See docs/DOMAIN-MOVE.md.

export const DEFAULT_SITE = "https://quantumguard.site", PRODUCTION_API = "https://api.quantumguard.site";
const tidy = (v) => (v || "").trim().replace(/\/+$/, "");
const good = (v, name) => { if (v && !/^https:\/\/[a-z0-9.-]+$/.test(v) && !/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(v)) throw new Error(`${name} must be an https:// address without a path`); return v; };

// A build that is not the live site: any branch but the main one, at Vercel or at Cloudflare Pages
export const isPreview = (e) => e.VERCEL_ENV === "preview" || (!!e.CF_PAGES && e.CF_PAGES_BRANCH !== (e.PRODUCTION_BRANCH || "main"));

// A preview must never quietly use the production API. Without VITE_API_URL it has none, and says so.
export const apiOf = (e) => tidy(e.VITE_API_URL) || (isPreview(e) ? "" : sitesOf(e)[0].api);

export function sitesOf(e) {
  const list = (e.VITE_SITES || "").split(",").map((pair) => pair.split("=").map(tidy)).filter(([site]) => site);
  if (!list.length) return [{ site: good(tidy(e.VITE_SITE_URL) || DEFAULT_SITE, "VITE_SITE_URL"), api: good(tidy(e.VITE_API_URL) || PRODUCTION_API, "VITE_API_URL") }];
  return list.map(([site, api]) => { if (!api) throw new Error("VITE_SITES needs site=api pairs"); return { site: good(site, "VITE_SITES"), api: good(api, "VITE_SITES") }; });
}

export function siteConfig(e) {
  const sites = sitesOf(e), preview = isPreview(e), api = good(apiOf(e), "VITE_API_URL");
  const domain = e.VITE_MAIL_DOMAIN || new URL(DEFAULT_SITE).hostname;
  const mail = (name) => e[`VITE_${name.toUpperCase()}_ADDRESS`] || `${name}@${domain}`;
  return {
    site: sites[0].site, api, sites: preview || e.VITE_API_URL ? [] : sites, hosts: sites.map((s) => new URL(s.site).host),
    brand: e.VITE_BRAND_NAME || "MANGSRI Technologies", brandSite: tidy(e.VITE_BRAND_SITE), company: e.VITE_COMPANY_NAME || "Mangsri QuantumGuard LLC", place: e.VITE_COMPANY_PLACE || "Montgomery, Alabama",
    mail: { support: mail("support"), security: mail("security"), privacy: mail("privacy"), legal: mail("legal"), careers: e.VITE_CAREERS_ADDRESS || "mangsri.careers@gmail.com" },
    academy: tidy(e.VITE_ACADEMY_URL), firebase: { project: e.VITE_FIREBASE_PROJECT || "quantumguard-1deb6", domain: e.VITE_FIREBASE_AUTH_DOMAIN || `${e.VITE_FIREBASE_PROJECT || "quantumguard-1deb6"}.firebaseapp.com` },
  };
}

/* After a move, the old address sends people to the same page on the new one. RETIRED_SITES="old.example, www.old.example" */
export const redirectsFrom = (e) => (e.RETIRED_SITES || "").split(",").map((h) => h.trim()).filter(Boolean).map((host) => {
  if (sitesOf(e)[0].site === `https://${host}`) throw new Error("RETIRED_SITES must not name the main site");
  return { source: "/:path*", has: [{ type: "host", value: host }], destination: `${sitesOf(e)[0].site}/:path*`, permanent: e.RETIRED_FOR_GOOD === "true" };
});
