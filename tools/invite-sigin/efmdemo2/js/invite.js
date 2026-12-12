/* ═══════════════════════════════════════════════════════════
   invite.js — driver-invite helpers (pure, framework-free)

   Flow ("Choice 2"):
     e-mail link  ->  SPA  /invite?inv=<opaque id>
                  ->  BFF  POST /api/invites/hint  {invite_id}  (short-lived id_token_hint)
                  ->  MSAL loginRedirect(InvitePasswordSet, extraQueryParameters.id_token_hint)
                  ->  B2C  (verify phone, set password)
                  ->  SPA  /  (MSAL handleRedirectPromise: tokens cached by MSAL)
                  ->  BFF  POST /api/invites/complete {invite_id} (Bearer)  -> invite consumed

   Kept separate from app.js so the logic is unit-testable with `node --test`.
═══════════════════════════════════════════════════════════ */
(function (root) {
  "use strict";

  const ID_RE        = /^[A-Za-z0-9_-]{20,128}$/;     // matches secrets.token_urlsafe(32)
  const PENDING_KEY  = "efm.pendingInvite";
  const PENDING_TTL  = 2 * 60 * 60 * 1000;            // 2 h: longer than any realistic journey

  /* Is the current URL the invite landing page?  -> { onRoute, inviteId } */
  function parseInviteRoute(loc, routePath = "/invite") {
    const path = (loc.pathname || "").replace(/\/+$/, "") || "/";
    if (path !== routePath) return { onRoute: false, inviteId: null };
    const inv = new URLSearchParams(loc.search || "").get("inv");
    return { onRoute: true, inviteId: inv && ID_RE.test(inv) ? inv : null };
  }

  /* Ask the BFF for a fresh id_token_hint. Never throws. */
  async function requestHint(bffBaseUrl, inviteId, fetchImpl) {
    const f = fetchImpl || root.fetch;
    let resp;
    try {
      resp = await f(`${bffBaseUrl}/api/invites/hint`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ invite_id: inviteId }),      // body, not URL: keeps the id out of access logs
      });
    } catch (e) {
      return { ok: false, status: 0, code: "network", message: "Could not reach the server.", retryable: true };
    }
    let body = null;
    try { body = await resp.json(); } catch (_) { /* non-JSON error page */ }
    if (resp.ok && body && body.id_token_hint) {
      return { ok: true, hint: body.id_token_hint, expiresIn: body.expires_in, emailMasked: body.email_masked };
    }
    const d = (body && body.detail) || {};
    const code = typeof d === "object" && d.code ? d.code : `http_${resp.status}`;
    return {
      ok: false, status: resp.status, code,
      message: (typeof d === "object" && d.message) || "Something went wrong.",
      retryable: resp.status >= 500 || resp.status === 429,
    };
  }

  /* Map a failure to what the driver sees. */
  function describeFailure(f) {
    switch (f.code) {
      case "invite_used":
        return { title: "You're already set up", message: "This invitation has already been used. Please sign in with your email and the password you chose.", action: "signin" };
      case "invite_expired":
        return { title: "Invitation expired", message: "Ask your manager to send you a new invitation.", action: "none" };
      case "invite_revoked":
        return { title: "Invitation no longer valid", message: "Ask your manager to send you a new invitation.", action: "none" };
      case "invite_not_found":
        return { title: "Invitation not found", message: "This link isn't valid. Check that you opened the full link from your email.", action: "none" };
      case "rate_limited":
        return { title: "Please wait a moment", message: "Too many attempts. Wait a few minutes, then use the link again.", action: "retry" };
      default:
        return { title: "We couldn't start your sign-in", message: f.message || "Please try again.", action: f.retryable ? "retry" : "none" };
    }
  }

  /* Tell the BFF the journey finished (consumes the invite). Retries transient errors. */
  async function completeInvite(bffBaseUrl, inviteId, accessToken, opts = {}) {
    const f = opts.fetchImpl || root.fetch;
    const sleep = opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    const attempts = opts.attempts || 3;
    let last;
    for (let i = 0; i < attempts; i++) {
      try {
        const resp = await f(`${bffBaseUrl}/api/invites/complete`, {
          method: "POST",
          headers: { "Authorization": `Bearer ${accessToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ invite_id: inviteId }),
        });
        if (resp.ok) {
          const b = await resp.json().catch(() => ({}));
          return { ok: true, alreadyCompleted: !!b.already_completed };
        }
        let d = {}; try { d = (await resp.json()).detail || {}; } catch (_) {}
        last = { ok: false, status: resp.status, code: d.code || `http_${resp.status}`, retryable: resp.status >= 500 };
      } catch (e) {
        last = { ok: false, status: 0, code: "network", retryable: true };
      }
      if (!last.retryable) break;
      if (i < attempts - 1) await sleep(500 * Math.pow(2, i));
    }
    return last;
  }

  /* Did this MSAL result come from the invite policy?  (tfp/acr claim) */
  function isInviteResponse(claims, invitePolicy) {
    const p = String((claims && (claims.tfp || claims.acr)) || "").toLowerCase();
    return !!p && p === String(invitePolicy || "").toLowerCase();
  }

  /* Remember which invite is in flight across the B2C round-trip. */
  function makePending(storage) {
    return {
      save(id) { try { storage.setItem(PENDING_KEY, JSON.stringify({ id, ts: Date.now() })); } catch (_) {} },
      read(now = Date.now()) {
        try {
          const v = JSON.parse(storage.getItem(PENDING_KEY) || "null");
          return v && v.id && now - v.ts < PENDING_TTL ? v.id : null;
        } catch (_) { return null; }
      },
      clear() { try { storage.removeItem(PENDING_KEY); } catch (_) {} },
    };
  }

  const api = { parseInviteRoute, requestHint, describeFailure, completeInvite, isInviteResponse, makePending };
  if (typeof module !== "undefined" && module.exports) module.exports = api;   // node --test
  else root.InviteFlow = api;                                                  // browser
})(typeof window !== "undefined" ? window : globalThis);
