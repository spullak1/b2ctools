/* ═══════════════════════════════════════════════════════════
   app.js — MSAL authentication logic for EFM B2C SPA
   Depends on: msal-browser, config.js, logger.js
═══════════════════════════════════════════════════════════ */
/* ─── Authority builder ─────────────────────────────────── */
const authority = (policy) =>
  `https://${B2C_CONFIG.tenant}.b2clogin.com/${B2C_CONFIG.domain}/${policy}`;

const bffScopes = ["https://efmnonprod.onmicrosoft.com/testwebapi/profile.read"];
let showPanel = false;
let showchgpwdbut = true;
//Known external federated domains (mirrors the B2C policy's DomainLookup table)
  const KNOWN_FEDERATED_DOMAINS = [
    "dev.ehi.com",
    "ehitest.onmicrosoft.com",
    "efleets.com",
    "em.com",
    "ehi.com"
  ];
  const B2C_FALLBACK_DOMAIN_HINT = "efmnonprod.b2clogin.com";

/* ─── MSAL instance ─────────────────────────────────────── */
const msalInstance = new msal.PublicClientApplication({
  auth: {
    clientId:                  B2C_CONFIG.clientId,
    authority:                 authority(B2C_CONFIG.policies.standard),
    knownAuthorities:          [`${B2C_CONFIG.tenant}.b2clogin.com`],
    redirectUri:               B2C_CONFIG.redirectUri,
    postLogoutRedirectUri:     B2C_CONFIG.postLogoutUri,
    navigateToLoginRequestUrl: false,
  },
  cache: {
    cacheLocation:          B2C_CONFIG.cacheLocation,
    storeAuthStateInCookie: false,
  },
  
  system: {
    // Route MSAL internal logs through our Logger
    loggerOptions: {
      loggerCallback(level, message, containsPii) {
        if (containsPii) return;  // never log PII
        const map = { 0: "ERROR", 1: "WARN", 2: "INFO", 3: "DEBUG" };
        Logger[map[level]?.toLowerCase() || "debug"]("MSAL_INTERNAL", { message });
      },
      piiLoggingEnabled:  false,
      logLevel:           msal.LogLevel.Info,
    },
  },
});

/* ═══════════════════════════════════════════════════════════
   UI Helpers
═══════════════════════════════════════════════════════════ */

function showToast(msg, type = "") {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className   = `show ${type}`;
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = ""; }, 3200);
}

function showView(id) {
  document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
  document.getElementById(id).classList.add("active");
}

function showchangepwbutton(savedchgpwdbutValue) {
  // Checks if the value is null, undefined, false, or the string "false"
  if (savedchgpwdbutValue || savedchgpwdbutValue === "false") {
    const passwordButtons = document.querySelectorAll('.change-pass-btn');
    passwordButtons.forEach(btn => {
      btn.classList.add('hidden'); // Hide them
    });
  }
}

/* ═══════════════════════════════════════════════════════════
   Auth Helpers
═══════════════════════════════════════════════════════════ */

function isPasswordChangeResponse(claims) {
  return (claims?.tfp || claims?.acr || "").toLowerCase().includes("passwordchange");
}

/* ═══════════════════════════════════════════════════════════
   Landing Page Renderer
═══════════════════════════════════════════════════════════ */

function renderLanding(account) {
  const claims = account.idTokenClaims || {};
  const name   = claims.name || claims.given_name || claims.email || account.username || "User";
  const email  = account.username || claims.email || "";
  const policy = (claims.tfp || claims.acr || "—").toUpperCase();
  

  document.getElementById("user-name").textContent    = name;
  document.getElementById("user-email").textContent   = email;
  document.getElementById("session-info").textContent = `Policy: ${policy}`;
  userEmail =email;
  /* Claims table */
  const SHOW_CLAIMS = [
    "sub", "oid", "name", "given_name", "family_name",
    "email", "tfp", "acr", "iss", "exp", "iat",
  ];
  const list = document.getElementById("claims-list");
  list.innerHTML = "";

  SHOW_CLAIMS.forEach(key => {
    if (claims[key] === undefined) return;
    const val = (key === "exp" || key === "iat")
      ? new Date(claims[key] * 1000).toLocaleString()
      : String(claims[key]);
    const highlight = ["tfp", "acr"].includes(key) ? "highlight" : "";
    const row = document.createElement("div");
    row.className = "claim-row";
    row.innerHTML = `<span class="claim-key">${key}</span>
                     <span class="claim-val ${highlight}">${val}</span>`;
    list.appendChild(row);
  });

  showView("landing-view");
  // At the bottom of the existing renderLanding(), add:
  console.log("renderLanding  showPanel: ",{showPanel});
 

  // Retrieve the stored value
  if (showPanel === "true")
  {
    console.log("showPanel .....:", showPanel);
    renderProfilePanel("loading");

    fetchProfile()
      .then(profile => {
        Logger.info("BFF_PROFILE_LOADED", { oid: profile.oid });
        renderProfilePanel("success", profile);
        renderPhonePanel("success", profile);
      })
      .catch(err => {
        Logger.error("BFF_PROFILE_FAILED", { error: err.message });
        renderProfilePanel("error", null, err.message);
      });
  }
}

function renderPhonePanel(state, profile = null, errorMsg = "") {
  // ── BFF profile + phone panel ────────────────────────────────────────
  const phonePanel = document.getElementById("phone-panel");
  const phoneInput = document.getElementById("phone-input");
  const saveBtn    = document.getElementById("btn-save-phone");
  const phoneHint  = document.getElementById("phone-hint");
  window._originalPhone = profile.phone?.mobile_phone_mfa || "";
  phoneInput.value = window._originalPhone;
  phonePanel.style.display = "";   // reveal panel

  // Store original phone for rollback reference
  window._originalPhone = null;
  // Wire up live validation
  phoneInput.addEventListener("input", () => {
    const { valid, hint } = validatePhone(phoneInput.value);
    phoneHint.textContent = hint;
    phoneHint.className   = `phone-hint ${valid ? "hint-ok" : "hint-err"}`;
    // Enable only when valid AND different from original
    const normalized = normalizePhone(phoneInput.value.trim());
    saveBtn.disabled = !(valid && normalized !== window._originalPhone);
  }); 
}


/* ═══════════════════════════════════════════════════════════
   Auth Actions
═══════════════════════════════════════════════════════════ */

async function signIn(type) {
  const policy = B2C_CONFIG.policies[type] || B2C_CONFIG.policies.standard;
  

  Logger.info("SIGNIN_INITIATED", { type, policy });
  let lhint = 'jane.doe.asdas@team688996.testinator.email';
  try {
    const resp = await msalInstance.loginRedirect({
      authority:            authority(policy),
      scopes:               B2C_CONFIG.scopes,
      correlationId:        Logger.correlationId,
      extraQueryParameters: { policy_type: type },
      loginHint:            lhint,
      
    });
    
  } catch (err) {
    Logger.error("SIGNIN_FAILED", { type, error: err.message, code: err.errorCode });
    showToast(`Sign-in failed: ${err.message}`, "error");
  }
}

/* ═══════════════════════════════════════════════════════════
   Auth Actions
═══════════════════════════════════════════════════════════ */

async function signIn2(type, value, emailOverride) {
  const policy = B2C_CONFIG.policies[type] || B2C_CONFIG.policies.standard;
  let lhint = '';
  Logger.info("SIGNIN_INITIATED", { type, policy, value });

  if (value === 'loadbffphonepanel') {
    sessionStorage.setItem("showPanelValue", "true"); // Store as string
    lhint = emailOverride || 'jane.doe.asdas@team688996.testinator.email';
  } else if (value === 'login-hintAnd-domain-hintForidp-oidc') {
    sessionStorage.setItem("showchgpwdbut", "false");
    lhint = 'efmdigimodoidctest@dev.ehi.com';
  } else if (value === 'login-hintAnd-domain-hintForidp-saml') {
    sessionStorage.setItem("showchgpwdbut", "false");
    lhint = 'efmdigimodsamltest@ehitest.onmicrosoft.com';
  } else if (value === 'login-hintForlocalAccount') {
    lhint = emailOverride || 'jane.doe.asdas@team688996.testinator.email';
  }

  Logger.info("lhint set to:", { lhint });
  try {
    await msalInstance.loginRedirect({
      authority:            authority(policy),
      scopes:               B2C_CONFIG.scopes,
      correlationId:        Logger.correlationId,
      loginHint:            lhint,
      extraQueryParameters: { policy_type: type },
    });
  } catch (err) {
    Logger.error("SIGNIN_FAILED", { type, error: err.message, code: err.errorCode });
    showToast(`Sign-in failed: ${err.message}`, "error");
  }
}

// ── Email validation ──────────────────────────────────────────────────────
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateEmail(raw) {
  if (!raw || !raw.trim()) return { valid: false, hint: "Email is required." };
  if (!EMAIL_RE.test(raw.trim())) {
    return { valid: false, hint: "Enter a valid email address." };
  }
  return { valid: true, hint: "✓ Valid email" };
}



async function changePassword() {
  const accounts = msalInstance.getAllAccounts();
  const hint     = accounts[0]?.username;
  Logger.info("PASSWORD_CHANGE_INITIATED", { hint });

  try {
    await msalInstance.loginRedirect({
      authority:     authority(B2C_CONFIG.policies.passwordChange),
      scopes:        B2C_CONFIG.scopes,
      loginHint:     hint,
      //prompt:        "login",
      correlationId: Logger.correlationId,
    });
  } catch (err) {
    Logger.error("PASSWORD_CHANGE_FAILED", { error: err.message, code: err.errorCode });
    showToast(`Password change failed: ${err.message}`, "error");
  }
}

async function signOut() {
  const accounts = msalInstance.getAllAccounts();
  const account  = accounts[0];
  Logger.info("SIGNOUT_INITIATED", { username: account?.username });

  try {
    await msalInstance.logoutRedirect({
      account,
      postLogoutRedirectUri: B2C_CONFIG.postLogoutUri,
      correlationId:         Logger.correlationId,
      onRedirectNavigate: (_url) => {
        sessionStorage.clear();
        return true; 
      },
    });
  } catch (err) {
    Logger.error("SIGNOUT_FAILED", { error: err.message });
    showToast("Sign-out failed", "error");
  }
}


// ── Phone validation ──────────────────────────────────────────────────────
async function bffFetch(path, options = {}) {
  const token = await getBffAccessToken();
  const resp  = await fetch(`${B2C_CONFIG.bffBaseUrl}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${token}`,
      "x-correlation-id": Logger.correlationId,
      ...(options.headers || {}),
    },
  });
  if (!resp.ok) {
    let detail = `BFF error ${resp.status}`;
    try { const b = await resp.json(); if (b?.detail) detail = b.detail; } catch {}
    throw new Error(detail);
  }
  // 2. Handle successful empty responses (e.g., 204 No Content)
  if (resp.status === 204 || resp.headers.get("content-length") === "0") {
    await new Promise(resp => setTimeout(resp,4000))
    return null; 
  }

  return resp.json();
}

/*async function fetchBffProfile() {
  return bffFetch("/api/profile");
}*/
// Accepts: +15551234567 | (555) 123-4567 | 555-123-4567 | 5551234567
const US_PHONE_RE = /^\+?1?\s*[-.]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}$/;

function normalizePhone(raw) {
  // Strip everything except digits
  const digits = raw.replace(/\D/g, "");
  // Must be 10 digits (US local) or 11 starting with 1
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits[0] === "1") return `+${digits}`;
  return null;
}

function validatePhone(raw) {
  if (!raw || !raw.trim()) return { valid: false, hint: "Phone number is required." };
  if (!US_PHONE_RE.test(raw.trim())) {
    return { valid: false, hint: "Enter a valid US number, e.g. (555) 123-4567 or +15551234567" };
  }
  const normalized = normalizePhone(raw.trim());
  if (!normalized) return { valid: false, hint: "Could not parse number — check digits." };
  return { valid: true, hint: "✓ Valid US/CA number", normalized };
}


async function updatePhoneAndSignInMFA() {
  const phoneInput = document.getElementById("phone-input");
  const saveBtn    = document.getElementById("btn-save-phone");
  const phoneHint  = document.getElementById("phone-hint");

  const { valid, normalized } = validatePhone(phoneInput.value);
  if (!valid || !normalized) return;  // button should be disabled — safety net

  saveBtn.disabled   = true;
  saveBtn.textContent = "⏳ Updating…";
  phoneHint.textContent = "";

  Logger.info("PHONE_UPDATE_INITIATED", { normalized });

  try {
    await bffFetch("/api/profile/phone", {
      method: "PATCH",
      body: JSON.stringify({ phone_number: normalized }),
    });

    Logger.info("PHONE_UPDATE_SUCCESS", { normalized });
    showToast("Phone updated — redirecting to MFA…", "success");
    const account = msalInstance.getAllAccounts()[0];
    // BFF confirmed Graph update → kick off MFA sign-in with new number
    
    /*await msalInstance.loginRedirect({
      authority:  authority(B2C_CONFIG.policies.mfa),
      scopes:     B2C_CONFIG.scopes,
      loginHint:  account?.username,
      prompt: 'login',
      correlationId: Logger.correlationId,
    });*/
      
      
      // 4. Log correctly using a template literal or direct variable
      Logger.info(`Account Name : ${account.username}`);
      console.log("Full MSAL Account Object:", account);
      const result = await msalInstance.loginPopup({
       authority:  authority(B2C_CONFIG.policies.mfa),
       scopes:     B2C_CONFIG.scopes,
       loginHint:  account?.username || account?.idTokenClaims?.email,
       prompt: 'login',
      });
      // ← resolves when user completes login in popup
      bootstrap();   
  } catch (err) {
    Logger.error("PHONE_UPDATE_FAILED", { error: err.message });
    // BFF handles Graph rollback server-side; restore UI to original
    phoneInput.value      = window._originalPhone || "";
    saveBtn.disabled      = true;
    saveBtn.textContent   = "📱 Save & Sign In with MFA";
    phoneHint.textContent = `Update failed: ${err.message}`;
    phoneHint.className   = "phone-hint hint-err";
    showToast(`Phone update failed: ${err.message}`, "error");
  }
}


async function goToEntraApp() {
    const userEmail = document.getElementById("user-email").innerText;
    const url =
      "https://login.microsoftonline.com/757fedb8-b0be-48ca-b830-a0a216bf987e/oauth2/v2.0/authorize?" +
      "client_id=0763f50e-8be7-49bf-bd0c-e52ffc6e3cd3" +
      "&response_type=code" +
      "&redirect_uri=http://localhost:3000/wex/callback" +
      "&scope=openid profile User.Read" +
      "&login_hint=" + encodeURIComponent(userEmail) + "&domain_hint=efmnonprod.onmicrosoft.com"
       console.log(url)
    window.location.href = url;
}

async function goToEEEApp() {  
      const B2C_FALLBACK_DOMAIN_HINT = "efmnonprod.b2clogin.com";
        // --- Usage example, e.g. inside your MSAL loginRedirect call setup ---
      const account = msalInstance.getActiveAccount();
      const email = account?.idTokenClaims?.email
        || account?.idTokenClaims?.preferred_username
        || account?.username;
      const currentPage = window.location.href;

      
      const domainHint = getDomainHintFromEmail(email);
      //const url = "http://localhost:3095/dashboard?domain_hint="+ encodeURIComponent(domainHint) +"&login_hint="+encodeURIComponent(email);
      const url = `http://localhost:3095/dashboard?domain_hint=+ ${encodeURIComponent(domainHint)}&origin=+${encodeURIComponent(currentPage)}`;
      // Fallback used to route through CIAM's federation trust straight to B2C
      //const url = "http://localhost:3095/dashboard?domain_hint=dev.ehi.com&login_hint="+encodeURIComponent(userEmail) 
      //const url = "http://localhost:3095/dashboard?domain_hint=efmnonprod.b2clogin.com"          
      //https://efmnonprod.b2clogin.com/efmnonprod.onmicrosoft.com/b2c_1a_ciamfederation/v2.0/.well-known/openid-configuration
      //https://efmnonprod.b2clogin.com/efmnonprod.onmicrosoft.com/b2c_1a_signinnomfa/v2.0/.well-known/openid-configuration
      console.log("goToEEEApp --->"+url)
      window.location.href = url;
}

function getDomainHintFromEmail(email) {
  if (!email || !email.includes("@")) {
    // No usable email — fall back to B2C rather than guessing
    return B2C_FALLBACK_DOMAIN_HINT;
  }
  const domain = email.split("@")[1].trim().toLowerCase();
  const isKnownFederatedDomain = KNOWN_FEDERATED_DOMAINS
    .some(known => known.toLowerCase() === domain);
  return isKnownFederatedDomain ? domain : B2C_FALLBACK_DOMAIN_HINT;
}

/* ═══════════════════════════════════════════════════════════
   Driver invitation flow (NEW)
   Helpers live in js/invite.js; this part touches MSAL + the DOM.
═══════════════════════════════════════════════════════════ */

const pendingInvite = InviteFlow.makePending(window.localStorage);

function renderInviteView({ title, message, busy = false, actions = [] }) {
  document.getElementById("invite-title").textContent   = title;
  document.getElementById("invite-message").textContent = message || "";
  document.getElementById("invite-spinner").style.display = busy ? "" : "none";
  ["signin", "retry", "signout"].forEach(a =>
    document.getElementById(`invite-btn-${a}`).style.display = actions.includes(a) ? "" : "none");
  showView("invite-view");
}

function inviteGoToSignIn() {
  history.replaceState({}, document.title, "/");
  showView("home-view");
}

/* Step 1: driver clicked the e-mail link -> hint from BFF -> MSAL starts InvitePasswordSet */
async function beginInvite(inviteId) {
  if (!inviteId) {
    Logger.warn("INVITE_LINK_INVALID", {});
    renderInviteView({ ...InviteFlow.describeFailure({ code: "invite_not_found" }), actions: [] });
    return;
  }
  renderInviteView({ title: "Preparing your secure sign-in…", message: "One moment.", busy: true });

  const r = await InviteFlow.requestHint(B2C_CONFIG.bffBaseUrl, inviteId);
  if (!r.ok) {
    Logger.warn("INVITE_HINT_REFUSED", { code: r.code, status: r.status });
    const d = InviteFlow.describeFailure(r);
    window._retryInvite = () => beginInvite(inviteId);
    renderInviteView({ title: d.title, message: d.message,
                       actions: d.action === "signin" ? ["signin"] : d.action === "retry" ? ["retry"] : [] });
    return;
  }

  pendingInvite.save(inviteId);                      // survives the B2C round-trip
  history.replaceState({}, document.title, "/");     // keep the invite id out of history / referrers
  Logger.info("INVITE_REDIRECT_TO_B2C", { policy: B2C_CONFIG.invite.policy });
  try {
    await msalInstance.loginRedirect({
      authority:            authority(B2C_CONFIG.invite.policy),
      scopes:               B2C_CONFIG.scopes,
      redirectUri:          B2C_CONFIG.redirectUri,
      correlationId:        Logger.correlationId,
      extraQueryParameters: { id_token_hint: r.hint },
    });
  } catch (err) {
    Logger.error("INVITE_LOGIN_REDIRECT_FAILED", { error: err.message, code: err.errorCode });
    renderInviteView({ title: "We couldn't start your sign-in", message: err.message, actions: ["signin"] });
  }
}

/* Step 2: back from B2C with tokens cached by MSAL -> tell the BFF (consumes the invite) */
async function finishInvite(result) {
  const inviteId = pendingInvite.read();
  if (!inviteId) {
    Logger.warn("INVITE_COMPLETE_SKIPPED", { reason: "no pending invite marker" });
    return "skipped";
  }
  const r = await InviteFlow.completeInvite(B2C_CONFIG.bffBaseUrl, inviteId, result.accessToken);
  if (r.ok) {
    pendingInvite.clear();
    Logger.info("INVITE_COMPLETED", { alreadyCompleted: r.alreadyCompleted });
    showToast("Password set - you're signed in", "success");
    return "ok";
  }
  Logger.error("INVITE_COMPLETE_FAILED", { code: r.code, status: r.status });
  if (!r.retryable) {                                // e.g. 403 wrong user, 410 revoked mid-flight
    pendingInvite.clear();
    renderInviteView({
      title: "We couldn't finish your invitation",
      message: "This invitation can no longer be used. Please sign out and contact your manager.",
      actions: ["signout"],
    });
    return "blocked";
  }
  showToast("Signed in, but we couldn't finalize your invitation. Contact support if this repeats.", "error");
  return "degraded";
}

/* ═══════════════════════════════════════════════════════════
   Bootstrap — runs on every page load
═══════════════════════════════════════════════════════════ */

async function bootstrap() {
  const loader = document.getElementById("loading");
  Logger.info("APP_BOOTSTRAP", { correlationId: Logger.correlationId });

  try {
    /* Handle redirect callback from B2C */
    const result = await msalInstance.handleRedirectPromise();

    /* NEW: e-mail invite landing page (/invite?inv=...).  Only when we are NOT
       returning from B2C - a returning response is handled below as usual. */
    const route = InviteFlow.parseInviteRoute(window.location, B2C_CONFIG.invite.route);
    if (!result && route.onRoute) {
      await beginInvite(route.inviteId);
      return;
    }

    const savedValue = sessionStorage.getItem("showPanelValue");
    const savedchgpwdbutValue = sessionStorage.getItem("showchgpwdbut");
    if (savedValue !== null) {
      showPanel = savedValue;
      console.log("showPanel Value restored:", showPanel);
    }
    if (result) {
      Logger.logAuthResult(result);
      msalInstance.setActiveAccount(result.account);
      if (isPasswordChangeResponse(result.idTokenClaims)) {
        Logger.info("PASSWORD_CHANGE_COMPLETE", { username: result.account?.username });
        showToast("Password changed successfully!", "success");
      }
      /* (raw ID/access token logging removed - Logger.logAuthResult already logs masked values) */
      showchangepwbutton(savedchgpwdbutValue)

      /* NEW: returning from the InvitePasswordSet journey -> consume the invite */
      if (InviteFlow.isInviteResponse(result.idTokenClaims, B2C_CONFIG.invite.policy)) {
        const outcome = await finishInvite(result);
        if (outcome === "blocked") return;
      }
    }

    /* Check for existing session */
    const accounts = msalInstance.getAllAccounts();
    if (accounts.length > 0) {
      /* NEW: prefer the account that just signed in (a manager may have an older one cached) */
      const account = result?.account || msalInstance.getActiveAccount() || accounts[0];
      msalInstance.setActiveAccount(account);
      Logger.logAccount(account);
      renderLanding(account);
    } else {
      Logger.info("NO_SESSION", { message: "Showing home view" });
      showView("home-view");
    }

  } catch (err) {
    Logger.error("BOOTSTRAP_ERROR", {
      error:   err.message,
      code:    err.errorCode,
      subCode: err.subError,
    });

    /* B2C-specific error handling */
    if (err.errorMessage?.includes("AADB2C90091")) {
      Logger.warn("B2C_USER_CANCELLED", { code: "AADB2C90091" });
      showToast("Operation cancelled.", "");
    } else if (err.errorMessage?.includes("AADB2C90118")) {
      Logger.warn("B2C_FORGOT_PASSWORD", { code: "AADB2C90118" });
      showToast("Redirecting to password reset…");
      await msalInstance.loginRedirect({
        authority:     authority(B2C_CONFIG.policies.passwordChange),
        scopes:        B2C_CONFIG.scopes,
        correlationId: Logger.correlationId,
      });
      return;
    } else {
      showToast(`Error: ${err.message}`, "error");
    }

    showView("home-view");
  } finally {
    loader.classList.add("hidden");
  }
}

async function getBffAccessToken() {
  const account = msalInstance.getActiveAccount() || msalInstance.getAllAccounts()[0];
  if (!account) throw new Error("No authenticated account.");
  try {
    const result = await msalInstance.acquireTokenSilent({ scopes: bffScopes, account });
    return result.accessToken;
  } catch (err) {
    // In CDN MSAL, check by error code string (no import for InteractionRequiredAuthError)
    if (err.name === "InteractionRequiredAuthError" || err.errorCode === "no_tokens_found") {
      await msalInstance.acquireTokenRedirect({ scopes: bffScopes });
    }
    throw err;
  }
}

async function fetchProfile() {
  const token    = await getBffAccessToken();
  const response = await fetch(`${B2C_CONFIG.bffBaseUrl}/api/profile`, {
    headers: {
      "Authorization": `Bearer ${token}`,
      "Content-Type":  "application/json",
      "x-correlation-id": Logger.correlationId,  // bonus: wires up your existing logger
    },
  });

  if (!response.ok) {
    let detail = `BFF error ${response.status}`;
    try { const b = await response.json(); if (b?.detail) detail = b.detail; } catch {}
    throw new Error(detail);
  }

  return response.json();
}


function renderProfilePanel(state, profile = null, errorMsg = "") {
  const panel = document.getElementById("profile-panel");
  if (!panel) return;

  if (state === "loading") {
    panel.innerHTML = `<div class="profile-loading">// Loading profile from BFF…</div>`;
    return;
  }

  if (state === "error") {
    panel.innerHTML = `
      <div class="profile-error-banner">
        <span class="profile-error-icon">⚠</span> ${errorMsg}
      </div>`;
    return;
  }

  // Build profile rows — skip null/undefined values
  const rows = [
    ["display_name",  "Display Name",  profile.display_name],
    ["given_name",    "Given Name",    profile.given_name],
    ["surname",       "Surname",       profile.surname],
    ["email",         "Email",         profile.email],
    ["job_title",     "Job Title",     profile.job_title],
    ["department",    "Department",    profile.department],
    ["company_name",  "Company",       profile.company_name],
    ["mobile_phone",  "Mobile",        profile.phone?.mobile_phone],
    ["office_phone",  "Office Phone",  profile.phone?.office_phone],
    ["mobile_phoneMFA","MobileMFA",    profile.phone?.mobile_phone_mfa],
    ["employee_id",   "Employee #",    profile.employee_id],
    ["customer_id",   "Customer #",    profile.customer_id],
    ["oid",           "OID",           profile.oid],
  ]
  .filter(([, , val]) => val)
  .map(([key, label, val]) => {
    const mono = ["employee_id","customer_id","oid"].includes(key) ? "mono" : "";
    return `<div class="claim-row">
      <span class="claim-key">${label}</span>
      <span class="claim-val ${mono}">${val}</span>
    </div>`;
  })
  .join("");

  panel.innerHTML = `<h3>// BFF Profile</h3>${rows}`;
}

/* ── Stamp policy labels on tiles from config ────────────── */
//document.getElementById("label-standard").textContent = B2C_CONFIG.policies.standard;
//document.getElementById("label-mfa").textContent      = B2C_CONFIG.policies.mfa;
//document.getElementById("label-nomfa").textContent    = B2C_CONFIG.policies.nomfa;
function submitBffEmail() {
  const input        = document.getElementById("bff-email-input");
  const hintEl       = document.getElementById("bff-email-hint");
  const policySelect = document.getElementById("bff-policy-select");

  const { valid, hint } = validateEmail(input.value);
  hintEl.textContent = hint;
  hintEl.className   = `email-collect-hint ${valid ? "hint-ok" : "hint-err"}`;

  if (!valid) return;

  const policyType = policySelect?.value || "nomfa";
  signIn2(policyType, "loadbffphonepanel", input.value.trim());
}

/* ── Populate BFF tile controls from config ──────────────── */
function populateBffTileControls() {
  // Email suggestions
  const datalist = document.getElementById("bff-email-options");
  if (datalist) {
    datalist.innerHTML = "";
    (B2C_CONFIG.testEmails || []).forEach(addr => {
      const opt = document.createElement("option");
      opt.value = addr;
      datalist.appendChild(opt);
    });
  }

  // Policy choices
  const policySelect = document.getElementById("bff-policy-select");
  if (policySelect) {
    policySelect.innerHTML = "";
    Object.entries(B2C_CONFIG.policies || {}).forEach(([key, policyName]) => {
      const opt = document.createElement("option");
      opt.value = key;          // e.g. "nomfa"
      opt.textContent = `${key} — ${policyName}`;
      policySelect.appendChild(opt);
    });
    // Default to nomfa if present, otherwise first entry
    if (B2C_CONFIG.policies?.nomfa) {
      policySelect.value = "nomfa";
    }
  }
}

populateBffTileControls();
bootstrap();
