// Loaded only when someone chooses Google, so nobody else downloads it.
import { initializeApp } from "firebase/app";
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut } from "firebase/auth";
import { call, setSession } from "./lib.js";

const app = initializeApp({
  apiKey: "AIzaSyDPAkvvr2d3r1Q1X-d_66mATWuM-odC_uc", // nosec: public identifier, not a secret. Firebase web keys only name the project
  authDomain: "quantumguard-1deb6.firebaseapp.com", projectId: "quantumguard-1deb6", appId: "1:935526339089:web:52d19bb016cca3dd5757b0",
});

export async function googleSignIn() {
  const auth = getAuth(app);
  let result;
  try { result = await signInWithPopup(auth, new GoogleAuthProvider()); }
  catch (e) { throw new Error(/popup-closed|cancelled/.test(e.code) ? "The Google window was closed before you signed in." : "Google sign-in did not work. Please try again, or use your e-mail address."); }
  const body = await call("/auth/google", { method: "POST", body: { id_token: await result.user.getIdToken() } });
  if (!body.mfa_required) { setSession(body); await bringOldHistory(result.user.uid); }
  signOut(auth).catch(() => {});      // QuantumGuard keeps its own session from here
  return body;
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
