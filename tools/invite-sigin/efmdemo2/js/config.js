/* ═══════════════════════════════════════════════════════════
   config.js — B2C tenant + policy configuration
   Update this file only. Nothing else needs to change.
═══════════════════════════════════════════════════════════ */
const B2C_CONFIG = {

  // ── Tenant ────────────────────────────────────────────────
  tenant:   "efmnonprod",
  domain:   "efmnonprod.onmicrosoft.com",

   testEmails: [
    "jane.doe.asdas@team688996.testinator.email",
    "calvin_phone@team688996.testinator.email",
    "calvin_nophone@team688996.testinator.emai",
    "efmdigimodoidctest@dev.ehi.com",
  ],
  // ── App Registration ──────────────────────────────────────
    //TestJwtWebApp
    clientId:  '3c9fd16d-917b-471c-a574-4a2b5f224cfe',
  // ── Custom Policies ───────────────────────────────────────
  policies: {
    SecondAndRegularLogin:  "B2C_1A_SIGNINADAPTIVE_Test",
    PasswordChange: "B2C_1A_PasswordChange",
  },

  // ── Driver invitation flow (NEW) ──────────────────────────
  // The e-mail link is  <origin>/invite?inv=<opaque id>.  The SPA asks the BFF
  // for a short-lived id_token_hint, then MSAL starts THIS policy itself, so
  // MSAL owns state / nonce / PKCE and can accept the response.
  // Not listed in `policies` on purpose: it must not appear in the sign-in picker.
  invite: {
    route:  "/invite",
    policy: "B2C_1A_InvitePasswordSet_Test",
  },

  // ── URIs (auto-calculated from current page) ──────────────
  //redirectUri:   window.location.origin + window.location.pathname,
 // postLogoutUri: window.location.origin + window.location.pathname,
 redirectUri:   'http://localhost:3085/',
 postLogoutUri: 'http://localhost:3085/',
  // ── Scopes ────────────────────────────────────────────────
  // Add API scopes here if calling a backend, e.g.:
  // "https://efmnonprod.onmicrosoft.com/api/user.read"
  scopes: ["openid", "profile", "email" , "https://efmnonprod.onmicrosoft.com/testwebapi/profile.read" ],

  //BFF URL 
  bffBaseUrl: "http://localhost:8000",
  // ── Cache ─────────────────────────────────────────────────
  // "sessionStorage" = cleared on tab close (recommended)
  // "localStorage"   = persists across tabs/sessions
  cacheLocation: "localStorage",
  storeAuthStateInCookie: false,
  // ── Log endpoint ──────────────────────────────────────────
  // Express server endpoint that receives structured logs
  logEndpoint: "/api/log",
};
