import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router";
import { Busy, MeProvider } from "./ui.jsx";
import { CatchErrors, KeepPlace } from "./moves.jsx";
import Layout from "./site/Layout.jsx";
import Home from "./site/Home.jsx";
import * as P from "./site/Pages.jsx";
import { Demo, Forgot, Reset, SignIn, Verify } from "./site/Auth.jsx";

const page = (load, name) => lazy(() => load().then((m) => ({ default: name ? m[name] : m.default })));
const app = () => import("./app/Pages.jsx");
const Shell = page(() => import("./app/Shell.jsx")), Scan = page(() => import("./app/Scan.jsx"));
const A = Object.fromEntries(["Overview", "Scans", "ScanDetail", "Inventory", "Plan", "Assets", "Alerts", "Team", "Settings", "Admin"].map((n) => [n, page(app, n)]));
const B = Object.fromEntries(["Support", "Ticket", "RiskReport"].map((n) => [n, page(() => import("./app/Business.jsx"), n)]));
const E = Object.fromEntries(["Estate", "EstateOverview", "EstateItems", "EstateCertificates", "Collectors", "Evidence", "ExecutiveReport", "Integrations"].map((n) => [n, page(() => import("./app/Enterprise.jsx"), n)]));
const wait = (el) => <Suspense fallback={<div className="main"><Busy /></div>}>{el}</Suspense>;

export default function App() {
  return (<CatchErrors><MeProvider><KeepPlace /><Routes>
    <Route element={<Layout />}>
      <Route index element={<Home />} /><Route path="platform" element={<P.Platform />} /><Route path="solutions" element={<P.Solutions />} /><Route path="pricing" element={<P.Pricing />} /><Route path="resources" element={<P.Resources />} /><Route path="docs" element={<P.Docs />} /><Route path="academy" element={<P.Academy />} /><Route path="about" element={<P.About />} /><Route path="careers" element={<P.Careers />} /><Route path="contact" element={<P.Contact />} /><Route path="security" element={<P.Security />} /><Route path="privacy" element={<P.Privacy />} /><Route path="terms" element={<P.Terms />} /><Route path="status" element={<P.Status />} /><Route path="acceptable-use" element={<P.AcceptableUse />} />
      <Route path="sign-in" element={<SignIn key="in" />} /><Route path="register" element={<SignIn key="up" register />} /><Route path="forgot-password" element={<Forgot />} /><Route path="reset-password" element={<Reset />} /><Route path="verify-email" element={<Verify />} /><Route path="demo" element={<Demo />} /><Route path="*" element={<P.NotFound />} />
    </Route>
    <Route path="app" element={wait(<Shell />)}>
      <Route index element={wait(<A.Overview />)} /><Route path="scan" element={wait(<Scan />)} /><Route path="scans" element={wait(<A.Scans />)} /><Route path="scans/:id" element={wait(<A.ScanDetail />)} /><Route path="inventory" element={wait(<A.Inventory />)} /><Route path="plan" element={wait(<A.Plan />)} /><Route path="assets" element={wait(<A.Assets />)} /><Route path="estate" element={wait(<E.Estate />)}><Route index element={wait(<E.EstateOverview />)} /><Route path="inventory" element={wait(<E.EstateItems />)} /><Route path="certificates" element={wait(<E.EstateCertificates />)} /><Route path="collectors" element={wait(<E.Collectors />)} /><Route path="evidence" element={wait(<E.Evidence />)} /><Route path="report" element={wait(<E.ExecutiveReport />)} /><Route path="integrations" element={wait(<E.Integrations />)} /></Route><Route path="alerts" element={wait(<A.Alerts />)} /><Route path="report" element={wait(<B.RiskReport />)} /><Route path="support" element={wait(<B.Support />)} /><Route path="support/:id" element={wait(<B.Ticket />)} /><Route path="team" element={wait(<A.Team />)} /><Route path="settings" element={wait(<A.Settings />)} /><Route path="admin" element={wait(<A.Admin />)} />
    </Route></Routes></MeProvider></CatchErrors>);
}
