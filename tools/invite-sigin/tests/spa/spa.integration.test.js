/*
 * Loads the REAL index.html + config.js + logger.js + invite.js + app.js in jsdom with a
 * mocked MSAL and a mocked BFF, then drives the three situations that matter.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const ROOT = path.resolve(__dirname, "../../efmdemo2");
const read = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");
const ID = "B".repeat(43);
const INVITE_POLICY = "B2C_1A_InvitePasswordSet_Test";

async function boot({ url, msalState = {}, bff = {}, seed }) {
  const calls = { loginRedirect: [], fetches: [], logout: 0 };
  const html = read("index.html").replace(/<script[^>]*src=[^>]*><\/script>/g, "");   // we inject scripts ourselves
  const dom = new JSDOM(html, {
    url, runScripts: "dangerously", pretendToBeVisual: true,
    beforeParse(w) {
      w.crypto.randomUUID = w.crypto.randomUUID || (() => "00000000-0000-4000-8000-000000000000");
      w.fetch = async (u, o = {}) => {
        const rec = { url: String(u), method: o.method || "GET", headers: o.headers || {} };
        calls.fetches.push(rec);
        if (rec.url.includes("/api/log")) return { ok: true, status: 200, json: async () => ({}) };
        for (const [needle, handler] of Object.entries(bff)) if (rec.url.includes(needle)) return handler(rec);
        throw new Error("unmocked fetch " + rec.url);
      };
      class PCA {
        async handleRedirectPromise() { return msalState.result || null; }
        getAllAccounts() { return msalState.accounts || (msalState.result ? [msalState.result.account] : []); }
        getActiveAccount() { return msalState.active || null; }
        setActiveAccount(a) { msalState.active = a; }
        async loginRedirect(req) { calls.loginRedirect.push(req); }
        async logoutRedirect() { calls.logout++; }
        async acquireTokenSilent() { return { accessToken: "AT-silent" }; }
      }
      w.msal = { PublicClientApplication: PCA, LogLevel: { Info: 2 } };
    },
  });
  const { window } = dom;
  if (seed) seed(window);                                          // e.g. the pending-invite marker from step 1
  for (const f of ["js/config.js", "js/logger.js", "js/invite.js", "js/app.js"]) {
    const s = window.document.createElement("script"); s.textContent = read(f); window.document.body.appendChild(s);
  }
  // wait for the async bootstrap() to settle (loading overlay is hidden in its `finally`)
  for (let i = 0; i < 100; i++) {
    if (window.document.getElementById("loading").classList.contains("hidden")) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  await new Promise((r) => setTimeout(r, 20));
  const activeView = () => [...window.document.querySelectorAll(".view.active")].map((v) => v.id);
  const text = (id) => window.document.getElementById(id).textContent;
  return { window, calls, activeView, text };
}

const json = (status, body) => ({ ok: status < 400, status, json: async () => body });
const pending = (w) => w.localStorage.setItem("efm.pendingInvite", JSON.stringify({ id: ID, ts: Date.now() }));
const account = (name, oid) => ({ username: `${name}@x.com`, idTokenClaims: { name, oid, tfp: INVITE_POLICY } });

test("1. email link -> hint -> MSAL starts the invite policy itself (the core fix)", async () => {
  const t = await boot({
    url: `http://localhost:3085/invite?inv=${ID}`,
    bff: { "/hint": () => json(200, { id_token_hint: "HINT.JWT.VALUE", expires_in: 600, email_masked: "d***@x.com" }) },
  });
  assert.equal(t.calls.loginRedirect.length, 1);
  const req = t.calls.loginRedirect[0];
  assert.match(req.authority, new RegExp(`/${INVITE_POLICY}$`));
  assert.equal(req.extraQueryParameters.id_token_hint, "HINT.JWT.VALUE");
  assert.equal(t.window.location.search, "");                     // invite id scrubbed from the address bar
  assert.equal(t.window.localStorage.getItem("efm.pendingInvite") !== null, true);
  const hintCall = t.calls.fetches.find((f) => f.url.endsWith("/api/invites/hint"));
  assert.equal(hintCall.method, "POST");
  assert.equal(hintCall.url.includes(ID), false);                 // invite id is not in the URL
  assert.equal(hintCall.headers.Authorization, undefined);        // driver has no token yet
});

test("2. already-used link -> friendly page, B2C is never contacted", async () => {
  const t = await boot({
    url: `http://localhost:3085/invite?inv=${ID}`,
    bff: { "/hint": () => json(410, { detail: { code: "invite_used", message: "used" } }) },
  });
  assert.equal(t.calls.loginRedirect.length, 0);
  assert.deepEqual(t.activeView(), ["invite-view"]);
  assert.match(t.text("invite-title"), /already set up/i);
  assert.notEqual(t.window.document.getElementById("invite-btn-signin").style.display, "none");
});

test("3. malformed link (no inv) -> invalid-link page, nothing sent to BFF", async () => {
  const t = await boot({ url: "http://localhost:3085/invite", bff: {} });
  assert.equal(t.calls.fetches.filter((f) => f.url.includes("/hint")).length, 0);
  assert.match(t.text("invite-title"), /not found/i);
});

test("4. return from B2C with pending marker -> /complete called with the invite access token", async () => {
  const drv = account("Driver", "oid-driver");
  const t = await boot({
    seed: pending,
    url: "http://localhost:3085/",
    msalState: { result: { account: drv, idTokenClaims: drv.idTokenClaims, idToken: "x.y.z", accessToken: "AT-invite" } },
    bff: { "/complete": () => json(200, { status: "used", already_completed: false }),
           "/api/profile": () => json(200, {}) },
  });
  const c = t.calls.fetches.find((f) => f.url.endsWith("/api/invites/complete"));
  assert.ok(c, "complete was called");
  assert.equal(c.headers.Authorization, "Bearer AT-invite");
  assert.deepEqual(t.activeView(), ["landing-view"]);
  assert.equal(t.text("user-name"), "Driver");
  assert.equal(t.window.localStorage.getItem("efm.pendingInvite"), null);   // marker cleared
});

test("5. /complete refused (403) -> driver is not dropped into the app", async () => {
  const drv = account("Driver", "oid-driver");
  const t = await boot({
    seed: pending,
    url: "http://localhost:3085/",
    msalState: { result: { account: drv, idTokenClaims: drv.idTokenClaims, idToken: "x.y.z", accessToken: "AT" } },
    bff: { "/complete": () => json(403, { detail: { code: "invite_user_mismatch", message: "x" } }) },
  });
  assert.deepEqual(t.activeView(), ["invite-view"]);
  assert.notEqual(t.window.document.getElementById("invite-btn-signout").style.display, "none");
});

test("6. normal SignInAdaptive return never touches the invite endpoints", async () => {
  const mgr = { username: "mgr@x.com", idTokenClaims: { name: "Manager", oid: "oid-mgr", tfp: "B2C_1A_SIGNINADAPTIVE_Test" } };
  const t = await boot({
    url: "http://localhost:3085/",
    msalState: { result: { account: mgr, idTokenClaims: mgr.idTokenClaims, idToken: "x.y.z", accessToken: "AT" } },
  });
  assert.equal(t.calls.fetches.filter((f) => f.url.includes("/api/invites")).length, 0);
  assert.deepEqual(t.activeView(), ["landing-view"]);
});

test("7. a manager's cached account does not hijack the driver's landing page", async () => {
  const mgr = { username: "mgr@x.com", idTokenClaims: { name: "Manager", oid: "oid-mgr", tfp: "B2C_1A_SIGNINADAPTIVE_Test" } };
  const drv = account("Driver", "oid-driver");
  const t = await boot({
    seed: pending,
    url: "http://localhost:3085/",
    msalState: { accounts: [mgr, drv], result: { account: drv, idTokenClaims: drv.idTokenClaims, idToken: "x.y.z", accessToken: "AT" } },
    bff: { "/complete": () => json(200, { status: "used", already_completed: false }) },
  });
  assert.equal(t.text("user-name"), "Driver");
});
