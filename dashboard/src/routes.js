// Page addresses, so every page can be linked, bookmarked and reached with the Back button.
export const PAGES = {
  home: ["/", "QuantumGuard: post-quantum cryptography scanner"],
  scan: ["/scanner", "Code scanner"],
  tls: ["/tls", "TLS analyzer"],
  agility: ["/agility", "Crypto agility"],
  unified: ["/risk", "Unified risk"],
  history: ["/history", "Scan history"],
  org: ["/organization", "Organization"],
  migration: ["/migration", "Migration tracker"],
  dashboard: ["/analytics", "Your scan trends"],
  nist: ["/sample-report", "Sample report"],
  docs: ["/docs", "Documentation"],
  team: ["/about", "About"],
  billing: ["/billing", "Plan and usage"],
  privacy: ["/privacy", "Privacy policy"],
  terms: ["/terms", "Terms of service"],
  security: ["/security", "Security"],
  disclaimer: ["/disclaimer", "Disclaimer"],
};

export const pathForPage = (page) => (PAGES[page] || PAGES.home)[0];
export const titleForPage = (page) => (PAGES[page] || PAGES.home)[1];
export const pageFromPath = (path) => {
  const clean = path.replace(/\/+$/, "") || "/";
  return Object.keys(PAGES).find((page) => PAGES[page][0] === clean) || null;
};
