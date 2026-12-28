// Loaded only when someone chooses Google, so nobody else downloads it.
import { initializeApp } from "firebase/app";
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut } from "firebase/auth";
import { call, setSignedIn } from "./lib.js";

// Staging has its own Firebase project, so its accounts and tokens mean nothing in production
const own = import.meta.env, project = own.VITE_FIREBASE_PROJECT || "quantumguard-1deb6";
const app = initializeApp({
  apiKey: own.VITE_FIREBASE_KEY || "AIzaSyDPAkvvr2d3r1Q1X-d_66mATWuM-odC_uc", // nosec: public identifier, not a secret. Firebase web keys only name the project
  authDomain: `${project}.firebaseapp.com`, projectId: project, appId: own.VITE_FIREBASE_APP || "1:935526339089:web:52d19bb016cca3dd5757b0",
});

async function chooseAccount() {
  const auth = getAuth(app);
  let result;
  try { result = await signInWithPopup(auth, new GoogleAuthProvider()); }
  catch (e) { throw new Error(/popup-closed|cancelled/.test(e.code) ? "The Google window was closed before you signed in." : "Google sign-in did not work. Please try again, or use your e-mail address."); }
  return { auth, user: result.user, token: await result.user.getIdToken() };
}

export async function googleSignIn() {
  const { auth, user, token } = await chooseAccount();
  const body = await call("/auth/google", { method: "POST", body: { id_token: token } });
  if (!body.mfa_required && !body.link_required) { setSignedIn(true); await bringOldHistory(user.uid); }
  signOut(auth).catch(() => {});      // QuantumGuard keeps its own session from here
  return body;
}

export async function googleConfirm(code) {
  const { auth, token } = await chooseAccount();
  signOut(auth).catch(() => {});
  return call("/auth/reauth", { method: "POST", body: { id_token: token, code: code || undefined } });
}

// Earlier versions kept scores for Google users in Firestore. Copy them once.
async function bringOldHistory(uid) {
  try {
    const { collection, getDocs, getFirestore, limit, query, where } = await import("firebase/firestore/lite");
    const found = await getDocs(query(collection(getFirestore(app), "scans"), where("userId", "==", uid), limit(200)));
    const scans = found.docs.map((d) => d.data()).filter((s) => Number.isInteger(s.score) && s.createdAt?.toDate)
      .map((s) => ({ target: String(s.filename || "scan").slice(0, 300), score: s.score, findings: s.findings || 0, created_at: s.createdAt.toDate().toISOString() }));
    if (scans.length) await call("/auth/import-history", { method: "POST", body: { scans } });
  } catch { /* old scores are a convenience: never block signing in */ }
}
