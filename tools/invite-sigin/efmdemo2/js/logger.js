/* ═══════════════════════════════════════════════════════════
   logger.js — Client-side structured logger
   Emits logs to both browser console and npm server console
   via POST /api/log  (industry-standard JSON log format)
═══════════════════════════════════════════════════════════ */

const Logger = (() => {

  /* ── Log levels with numeric priority ────────────────── */
  const LEVELS = { DEBUG: 0, INFO: 1, WARN: 2, ERROR: 3 };

  /* ── Minimum level to emit (change to DEBUG for verbose) */
  const MIN_LEVEL = LEVELS.DEBUG;

  /* ── Correlation ID — unique per browser session ─────── */
  const correlationId =
    sessionStorage.getItem("efm_correlationId") ||
    (() => {
      const id = crypto.randomUUID();
      sessionStorage.setItem("efm_correlationId", id);
      return id;
    })();

  /* ── Browser console color map ───────────────────────── */
  const BROWSER_STYLES = {
    DEBUG: "color:#4a6a8a; font-family:monospace",
    INFO:  "color:#0ea5e9; font-family:monospace; font-weight:600",
    WARN:  "color:#fbbf24; font-family:monospace; font-weight:600",
    ERROR: "color:#f43f5e; font-family:monospace; font-weight:600",
  };

  /* ── Token masking — never log raw token strings ─────── */
  function maskToken(token) {
    if (!token || typeof token !== "string") return null;
    if (token.length <= 20) return "***";
    return `${token.substring(0, 8)}...${token.substring(token.length - 6)}`;
  }

  /* ── Decode JWT claims without verifying signature ────── */
  function decodeJwtClaims(token) {
    try {
      if (!token) return null;
      const payload = token.split(".")[1];
      const decoded = JSON.parse(atob(payload.replace(/-/g,"+").replace(/_/g,"/")));
      // Scrub sensitive fields before logging
      const { sub, oid, name, email, given_name, family_name,
              tfp, acr, iss, aud, exp, iat, nbf, ver } = decoded;
      return { sub, oid, name, email, given_name, family_name,
               tfp, acr, iss, aud, exp, iat, nbf, ver };
    } catch {
      return null;
    }
  }

  /* ── Core emit function ──────────────────────────────── */
  function emit(level, event, data = {}) {
    if (LEVELS[level] < MIN_LEVEL) return;

    const entry = {
      timestamp:     new Date().toISOString(),
      level,
      service:       "efm-identity-portal",
      env:           window.location.hostname === "localhost" ? "local" : "prod",
      correlationId,
      event,
      url:           window.location.origin + window.location.pathname,   // no ?inv= / #code= (credentials)
      userAgent:     navigator.userAgent.split(" ").pop(), // abbreviated
      ...data,
    };

    // ── 1. Browser console ────────────────────────────────
    const style = BROWSER_STYLES[level] || BROWSER_STYLES.INFO;
    console.groupCollapsed(`%c[${level}] ${event}`, style);
    console.log(entry);
    console.groupEnd();

    // ── 2. Ship to Express server console ─────────────────
    if (B2C_CONFIG?.logEndpoint) {
      fetch(B2C_CONFIG.logEndpoint, {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify(entry),
        // fire-and-forget — don't block auth flows on log failures
        keepalive: true,
      }).catch(() => { /* silent — logging must never break auth */ });
    }
  }

  /* ── Public API ──────────────────────────────────────── */
  return {
    debug: (event, data)  => emit("DEBUG", event, data),
    info:  (event, data)  => emit("INFO",  event, data),
    warn:  (event, data)  => emit("WARN",  event, data),
    error: (event, data)  => emit("ERROR", event, data),

    /* Specialized: log MSAL AuthenticationResult safely */
    logAuthResult(result) {
      if (!result) return;
      const claims = result.idTokenClaims || {};
      emit("INFO", "MSAL_AUTH_SUCCESS", {
        account:        result.account?.username,
        policy:         (claims.tfp || claims.acr || "unknown").toUpperCase(),
        idTokenClaims:  decodeJwtClaims(result.idToken),
        accessToken:    maskToken(result.accessToken),
        idToken:        maskToken(result.idToken),
        scopes:         result.scopes,
        expiresOn:      result.expiresOn?.toISOString(),
        fromCache:      result.fromCache,
        tokenType:      result.tokenType,
      });
    },

    /* Specialized: log active account on page load */
    logAccount(account) {
      if (!account) return;
      const claims = account.idTokenClaims || {};
      emit("INFO", "SESSION_RESTORED", {
        username: account.username,
        oid:      claims.oid,
        policy:   (claims.tfp || claims.acr || "unknown").toUpperCase(),
        exp:      claims.exp ? new Date(claims.exp * 1000).toISOString() : null,
      });
    },

    /* Expose correlationId for use in API calls (x-correlation-id header) */
    correlationId,
  };
})();
