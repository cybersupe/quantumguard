// What this build is called and where it lives. The values come from site.config.mjs.
export const SITE = __SITE__;
const strip = (origin) => origin.replace("://www.", "://");
/* One build can serve the old and the new domain. Each talks to the API under its own domain, because browsers send the
   session cookie only there. */
export const apiFor = (origin, conf = SITE) => conf.sites.find((s) => strip(s.site) === strip(origin || ""))?.api || conf.api;
export const Mail = ({ to }) => <a href={`mailto:${SITE.mail[to]}`}>{SITE.mail[to]}</a>;
