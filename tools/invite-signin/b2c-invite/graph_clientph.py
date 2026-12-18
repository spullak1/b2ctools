"""
graph_client.py — Microsoft Graph API helpers for Azure AD B2C user management
-------------------------------------------------------------------------------
Provides:
  get_access_token()       — MSAL client-credentials token acquisition
  graph_headers()          — Authorization header builder
  get_b2c_user_by_email()  — Look up existing user by emailAddress identity
  create_b2c_account()     — Create a new B2C local account
  update_b2c_account()     — Patch display/given/surname on existing account
  upsert_b2c_account()     — Create OR update depending on existence; returns
                             (user, temp_password, was_created: bool)
  set_phone_attributes()   — Dedicated function to set mobilePhone /
                             businessPhones on any user object

All functions accept (config, token, ...) so the caller owns auth lifecycle.
"""

import uuid
import logging

import msal
import requests
import time

log = logging.getLogger(__name__)


# =============================================================================
# AUTH
# =============================================================================

def get_access_token(config: dict) -> str:
    """
    Acquire an OAuth2 client-credentials token from Microsoft identity platform.

    Raises RuntimeError if the token cannot be obtained so the caller gets a
    clear, actionable message instead of a cryptic KeyError downstream.
    """
    authority = f"https://login.microsoftonline.com/{config['tenant_id']}"

    app = msal.ConfidentialClientApplication(
        client_id=config["client_id"],
        client_credential=config["client_secret"],
        authority=authority,
    )
    result = app.acquire_token_for_client(scopes=config["graph_scopes"])
    if "access_token" not in result:
        raise RuntimeError(
            f"Failed to acquire Graph token: "
            f"{result.get('error_description', result)}"
        )
    log.info("Graph access token acquired.")
    return result["access_token"]


def graph_headers(token: str) -> dict:
    """Return the JSON + Bearer Authorization headers required by Graph API."""
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type":  "application/json",
    }



# =============================================================================
# LOOKUP
# =============================================================================

def get_b2c_user_by_email(config: dict, token: str, email: str) -> dict | None:
    from urllib.parse import urlencode

    domain = config["b2c_domain"]

    # ✅ signInType is NOT filterable — issuer + issuerAssignedId is sufficient
    filt = (
        f"identities/any("
        f"i:i/issuer eq '{domain}' "
        f"and i/issuerAssignedId eq '{email}')"
    )

    headers = {
        **graph_headers(token),
        "ConsistencyLevel": "eventual",
    }

    params = urlencode({
        "$filter": filt,
        "$count":  "true",
        "$select": (
            "id,displayName,givenName,surname,"
            "mobilePhone,businessPhones,accountEnabled,identities"
        ),
    })

    url = f"{config['graph_base']}/users?{params}"
    log.debug("Graph lookup URL: %s", url)

    response = requests.get(url, headers=headers, timeout=30)

    if response.status_code == 200:
        users = response.json().get("value", [])
        if users:
            log.info(
                "Existing B2C account found — id: %s  email: %s",
                users[0]["id"], email,
            )
            return users[0]
        log.info("No existing B2C account for email: %s", email)
        return None

    raise RuntimeError(
        f"Graph user lookup failed [{response.status_code}]: {response.text}"
    )

# =============================================================================
# CREATE
# =============================================================================

def create_b2c_account(
    config: dict,
    token: str,
    display_name: str,
    given_name: str,
    surname: str,
    email: str,
    temp_password: str = None,
) -> tuple[dict, str]:
    """
    Create a new B2C local account with an emailAddress identity.

    A random temporary password is generated when *temp_password* is None.
    The password is returned to the caller so it can be included in the
    invite email; it is never stored here.

    Returns:
      (user_dict, temp_password)
    """
    if temp_password is None:
        temp_password = f"Tmp-{uuid.uuid4().hex[:10]}!"

    upn_local = email.replace("@", "_").replace(".", "-").replace("+","-")
    upn = f"{upn_local}@{config['b2c_domain']}"

    payload = {
        "displayName":       display_name,
        "givenName":         given_name,
        "surname":           surname,
        "accountEnabled":    True,
        "userPrincipalName": upn,
        "identities": [{
            "signInType":       "emailAddress",
            "issuer":           config["b2c_domain"],
            "issuerAssignedId": email,
        }],
        "passwordProfile": {
            "password":                             temp_password,
            "forceChangePasswordNextSignIn":        False,
            "forceChangePasswordNextSignInWithMfa": False,
        },
        "passwordPolicies": "DisablePasswordExpiration",
    }

    response = requests.post(
        f"{config['graph_base']}/users",
        headers=graph_headers(token),
        json=payload,
        timeout=30,
    )
    if response.status_code not in (200, 201):
        raise RuntimeError(
            f"Failed to create B2C account [{response.status_code}]: "
            f"{response.text}"
        )

    user = response.json()
    log.info("B2C account created — id: %s  email: %s", user["id"], email)
    return user, temp_password


# =============================================================================
# UPDATE
# =============================================================================

def update_b2c_account(
    config: dict,
    token: str,
    user_id: str,
    display_name: str = None,
    given_name: str = None,
    surname: str = None,
) -> None:
    """
    PATCH mutable profile fields on an existing B2C account.

    Only fields explicitly passed (non-None) are included in the PATCH body,
    so callers can update a single attribute without touching the others.

    Graph PATCH /users/{id} returns 204 on success (no body).
    """
    patch_body = {}
    if display_name is not None:
        patch_body["displayName"] = display_name
    if given_name is not None:
        patch_body["givenName"] = given_name
    if surname is not None:
        patch_body["surname"] = surname

    if not patch_body:
        log.info("update_b2c_account called with no fields to update — skipping.")
        return

    response = requests.patch(
        f"{config['graph_base']}/users/{user_id}",
        headers=graph_headers(token),
        json=patch_body,
        timeout=30,
    )
    if response.status_code != 204:
        raise RuntimeError(
            f"Failed to update B2C account {user_id} "
            f"[{response.status_code}]: {response.text}"
        )
    log.info("B2C account updated — id: %s  fields: %s", user_id, list(patch_body))


# =============================================================================
# UPSERT  (create or update)
# =============================================================================

def upsert_b2c_account(
    config: dict,
    token: str,
    display_name: str,
    given_name: str,
    surname: str,
    email: str,
    temp_password: str = None,
    mobile_phone_mfa: str = None,
) -> tuple[dict, str, bool]:
    """
    Create the account if it does not exist; update it if it does.

    This is the primary entry point for provisioning — callers should prefer
    this over calling create/update directly.

    Update behaviour on existing accounts:
      • displayName, givenName, surname  — always refreshed from caller args
      • password / identities            — left unchanged (Graph restricts
        issuerAssignedId updates via PATCH; re-invite reuses existing creds)
      • mobile_phone_mfa                 — set when provided; maps to
        strongAuthenticationPhoneNumber (B2C PhoneFactor field) via the
        authentication/phoneMethods API.  Set_phone_attributes() handles
        the regular directory fields (mobilePhone / businessPhones) separately.

    Parameters:
      mobile_phone_mfa — E.164 string, e.g. "+14155552671"
                         When provided, sets strongAuthenticationPhoneNumber
                         so the B2C invite journey can pre-fill the phone
                         entry form (step 3) without asking the user to type
                         their number from scratch.
                         Validated to E.164 before any Graph call is made.

    Returns:
      (user_dict, temp_password, was_created)
        was_created — True  → account was newly created
                      False → account already existed and was updated
    """
    existing = get_b2c_user_by_email(config, token, email)

    if existing is None:
        # ── CREATE path ───────────────────────────────────────────────────────
        user, pwd = create_b2c_account(
            config=config,
            token=token,
            display_name=display_name,
            given_name=given_name,
            surname=surname,
            email=email,
            temp_password=temp_password,
        )
        was_created = True
    else:
        # ── UPDATE path ───────────────────────────────────────────────────────
        user_id = existing["id"]
        log.info(
            "Account already exists (id: %s) — updating profile fields.", user_id
        )
        update_b2c_account(
            config=config,
            token=token,
            user_id=user_id,
            display_name=display_name,
            given_name=given_name,
            surname=surname,
        )

        # Return the existing user dict (enriched with any caller-supplied fields)
        existing.update({
            "displayName": display_name,
            "givenName":   given_name,
            "surname":     surname,
        })

        # Re-generate a temp password so the re-invite carries a fresh credential.
        # The caller decides whether to actually send the email again.
        if temp_password is None:
            temp_password = f"Tmp-{uuid.uuid4().hex[:10]}!"

        user        = existing
        pwd         = temp_password
        was_created = False

    # ── MFA phone (both paths) ────────────────────────────────────────────────
    # Set strongAuthenticationPhoneNumber via authentication/phoneMethods so
    # the B2C PasswordReset journey pre-fills the phone entry step.
    # Validates E.164 before making any Graph call; raises ValueError early
    # if the caller supplied a malformed number.
    if mobile_phone_mfa is not None:
        set_mfa_phone(
            config=config,
            token=token,
            user_id=user["id"],
            phone_e164=mobile_phone_mfa,
        )

    return user, pwd, was_created


# =============================================================================
# PHONE ATTRIBUTES
# =============================================================================

def set_phone_attributes(
    config: dict,
    token: str,
    user_id: str,
    mobile_phone: str = None,
    business_phones: list[str] = None,
) -> None:
    """
    Set mobilePhone and/or businessPhones on a B2C user object.

    Both parameters are optional — pass only the ones you need to update.
    Passing an empty string ("") or empty list ([]) explicitly clears the field.

    Graph field notes:
      mobilePhone      — single string  e.g. "+1 4155552671"
      businessPhones   — list of strings, typically one entry in B2C

    Format recommendation: E.164  (+<country_code><number>) ensures
    compatibility with B2C MFA SMS and Graph phoneMethods later.

    Raises RuntimeError if the PATCH fails (non-204 response).
    """
    patch_body = {}

    if mobile_phone is not None:
        patch_body["mobilePhone"] = mobile_phone or None  # "" → null in Graph

    if business_phones is not None:
        patch_body["businessPhones"] = business_phones

    if not patch_body:
        log.info(
            "set_phone_attributes: no phone fields supplied for user %s — skipping.",
            user_id,
        )
        return

    response = requests.patch(
        f"{config['graph_base']}/users/{user_id}",
        headers=graph_headers(token),
        json=patch_body,
        timeout=30,
    )
    if response.status_code != 204:
        raise RuntimeError(
            f"Failed to set phone attributes for user {user_id} "
            f"[{response.status_code}]: {response.text}"
        )

    log.info(
        "Phone attributes set — id: %s  mobile: %s  business: %s",
        user_id,
        patch_body.get("mobilePhone", "(unchanged)"),
        patch_body.get("businessPhones", "(unchanged)"),
    )

# =============================================================================
# MFA PHONE  (strongAuthenticationPhoneNumber — the B2C PhoneFactor field)
# =============================================================================

def validate_e164(phone: str) -> str:
    """
    Validate and normalise a phone number to E.164 format.

    E.164 rules: starts with '+', followed by 7–15 digits, no spaces or
    dashes (Graph and B2C PhoneFactor both require this format).

    Returns the normalised string (strips internal whitespace so callers
    can pass "+1 415 555 2671" and it still works).
    Raises ValueError with an actionable message if the format is wrong.
    """
    import re
    # Strip whitespace only — preserve country code structure
    normalised = re.sub(r"\s", "", phone.strip())
    if not re.fullmatch(r"\+[1-9]\d{6,14}", normalised):
        raise ValueError(
            f"Phone number '{phone}' is not valid E.164. "
            f"Expected format: +<country_code><number>, e.g. +14155552671"
        )
    return normalised


def set_mfa_phone(
    config: dict,
    token: str,
    user_id: str,
    phone_e164: str,
) -> None:
    """
    Set the MFA phone number (strongAuthenticationPhoneNumber) on a B2C user
    via the Graph authentication/phoneMethods API.

    This is the field that B2C's PhoneFactor-InputOrVerify TP reads as
    strongAuthenticationPhoneNumber and uses to pre-fill / skip the phone
    entry form. It is SEPARATE from mobilePhone / businessPhones (regular
    directory fields set by set_phone_attributes).

    Write strategy — upsert via GET-then-POST-or-PUT:
      1. GET  /users/{id}/authentication/phoneMethods
             to find any existing mobile method and its Graph-assigned id.
      2a. If none exists  → POST to create with phoneType="mobile".
      2b. If one exists   → PUT  to update in-place (avoids duplicate entry).

    Raises ValueError  if phone_e164 fails E.164 validation.
    Raises RuntimeError if any Graph call returns an unexpected status.
    """
    phone_e164 = validate_e164(phone_e164)

    methods_url = (
        f"{config['graph_base']}/users/{user_id}/authentication/phoneMethods"
    )
    headers = graph_headers(token)

    # ── Step 1: GET existing phone methods ────────────────────────────────────
    """resp = requests.get(methods_url, headers=headers, timeout=30)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to read phoneMethods for user {user_id} "
            f"[{resp.status_code}]: {resp.text}"
        )
    """
  # ── Step 1: GET existing phone methods (with retry for B2C replication) ──
    for attempt in range(4):
        resp = requests.get(methods_url, headers=headers, timeout=30)
        if resp.status_code == 200:
            break
        if resp.status_code == 404 and attempt < 3:
            time.sleep(2 ** attempt)  # waits 1s, 2s, 4s
            continue
        raise RuntimeError(
            f"Failed to read phoneMethods for user {user_id} "
            f"[{resp.status_code}]: {resp.text}"
        )  
    existing_methods = resp.json().get("value", [])
    existing_mobile  = next(
        (m for m in existing_methods if m.get("phoneType") == "mobile"),
        None,
    )

    payload = {"phoneNumber": phone_e164, "phoneType": "mobile"}

    if existing_mobile is None:
        # ── Step 2a: POST — no mobile method on this account yet ─────────────
        resp = requests.post(
            methods_url, headers=headers, json=payload, timeout=30
        )
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"Failed to create MFA phone for user {user_id} "
                f"[{resp.status_code}]: {resp.text}"
            )
        log.info(
            "MFA phone created — id: %s  phone: %s", user_id, phone_e164
        )
    else:
        # ── Step 2b: PUT — update the existing mobile method in-place ─────────
        method_id = existing_mobile["id"]
        resp = requests.patch(
            f"{methods_url}/{method_id}",
            headers=headers,
            json=payload,
            timeout=30,
        )
        if resp.status_code not in (200, 204):
            raise RuntimeError(
                f"Failed to update MFA phone for user {user_id} "
                f"[{resp.status_code}]: {resp.text}"
            )
        log.info(
            "MFA phone updated — id: %s  phone: %s  method_id: %s",
            user_id, phone_e164, method_id,
        )


def debug_graph_lookup(config: dict, token: str, email: str):
    """Diagnostic: print exact request and try progressively simpler queries."""
    import json

    base = f"{config['graph_base']}/users"
    headers = {
        **graph_headers(token),
        "ConsistencyLevel": "eventual",
    }

    print(f"\n{'='*60}")
    print(f"graph_base   : {config['graph_base']}")
    print(f"b2c_domain   : {config['b2c_domain']}")
    print(f"email        : {email}")
    print(f"{'='*60}")

    # Test 1 — bare list (no filter), confirms token + base URL are valid
    print("\n[Test 1] Plain /users (no filter)...")
    r = requests.get(f"{base}?$top=1", headers=graph_headers(token), timeout=30)
    print(f"  Status: {r.status_code}")

    # Test 2 — filter by issuerAssignedId only (no signInType)
    print("\n[Test 2] Filter by issuerAssignedId only...")
    params = {
        "$filter": f"identities/any(i:i/issuerAssignedId eq '{email}')",
        "$count":  "true",
        "$select": "id,displayName,identities",
    }
    r = requests.get(base, headers=headers, params=params, timeout=30)
    print(f"  Status : {r.status_code}")
    print(f"  URL    : {r.url}")
    print(f"  Body   : {r.text[:300]}")

    # Test 3 — full filter with domain
    print("\n[Test 3] Full filter with issuer + signInType...")
    params = {
        "$filter": (
            f"identities/any("
            f"i:i/issuer eq '{config['b2c_domain']}' "
            f"and i/issuerAssignedId eq '{email}' "
            f"and i/signInType eq 'emailAddress')"
        ),
        "$count":  "true",
        "$select": "id,displayName,identities",
    }
    r = requests.get(base, headers=headers, params=params, timeout=30)
    print(f"  Status : {r.status_code}")
    print(f"  URL    : {r.url}")
    print(f"  Body   : {r.text[:300]}")