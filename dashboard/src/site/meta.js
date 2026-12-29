import { SITE } from "../config.jsx";
// Title and description for each public page. Also the list of pages that are pre-rendered and put in the sitemap.
export const META = {
  "/": ["QuantumGuard: find the cryptography you need to replace", "Find RSA, elliptic-curve and other risky cryptography in code and TLS settings, and plan the move to NIST post-quantum standards. Free during beta."],
  "/platform": ["Platform | QuantumGuard", "Scan code and domains, keep a cryptographic inventory, watch for changes and track the work to replace old algorithms."],
  "/solutions": ["Solutions | QuantumGuard", "How security, engineering and compliance teams use QuantumGuard to prepare for post-quantum cryptography."],
  "/pricing": ["Pricing | QuantumGuard", "QuantumGuard is free during the beta. No card is needed."],
  "/resources": ["Post-quantum cryptography explained | QuantumGuard", "What quantum computers change, which NIST standards replace RSA and elliptic curves, and how to start."],
  "/docs": ["Documentation | QuantumGuard", "How scanning and scoring work, the API, using QuantumGuard in CI, and known limits."],
  "/academy": ["QuantumGuard Academy", `Practical technology and security courses from ${SITE.brand}, in English and Telugu.`],
  "/about": [`About ${SITE.brand} | QuantumGuard`, `${SITE.brand} is the brand behind QuantumGuard and QuantumGuard Academy.`],
  "/careers": ["Careers | QuantumGuard", "How to apply to work on QuantumGuard."],
  "/contact": ["Request a demo or contact us | QuantumGuard", "Ask for a demo, talk about a pilot, or get help."],
  "/security": ["Security | QuantumGuard", "How your code and account are protected, what is not done yet, and how to report a vulnerability."],
  "/privacy": ["Privacy policy | QuantumGuard", "What we collect, why, how long we keep it, and your choices."],
  "/terms": ["Terms of service | QuantumGuard", "The terms for using QuantumGuard."],
  "/status": ["Service status | QuantumGuard", "Whether the QuantumGuard service answers right now, checked from your browser."],
  "/acceptable-use": ["Acceptable use and authorized scanning | QuantumGuard", "What you may scan with QuantumGuard, and what you may not."],
};
export const metaFor = (path) => { const [title, description] = META[path] || ["QuantumGuard", ""]; return { title, description }; };
