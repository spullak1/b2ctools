"""
graph_client.py
---------------
BFF → Microsoft Graph API calls.

Auth strategy:
  Client Credentials (app-only).  The BFF holds its own
  graph_client_id + graph_client_secret and acquires a Graph
  access_token independently of the user's B2C token.

The user is identified solely by `oid` extracted from the
validated B2C token.

Graph permissions required (Application type, admin-consented):
  User.Read.All                          ← read user object
  UserAuthenticationMethod.Read.All      ← read enrolled phone (MFA)
"""

import logging
import time
from typing import Any, Optional

import httpx

from config import Settings
from models import PhoneProfile, UserProfile

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"

# Well-known GUID for the "mobile" phone method in the Authentication Methods API
MOBILE_PHONE_METHOD_ID = "3179e48a-750b-4051-897c-87b9720928f7"

# Extension app ID — the app registration used when writing extension attributes.
# Replace with your actual extensions app ID (no hyphens).
# Example: "extension_ab12cd34ef56_customerId"
#EXTENSION_APP_ID = "YOUR_EXTENSIONS_APP_ID_NO_HYPHENS"


# ── Token cache (simple in-process, single-tenant) ────────────────────────────

class _TokenCache:
    def __init__(self) -> None:
        self._token: Optional[str] = None
        self._expires_at: float = 0.0

    def get(self) -> Optional[str]:
        if self._token and time.time() < self._expires_at - 60:
            return self._token
        return None

    def set(self, token: str, expires_in: int) -> None:
        self._token = token
        self._expires_at = time.time() + expires_in


_token_cache = _TokenCache()


async def _get_graph_token(settings: Settings) -> str:
    """Acquire a Graph access_token using client credentials (cached)."""
    cached = _token_cache.get()
    if cached:
        return cached

    async with httpx.AsyncClient() as client:
        resp = await client.post(
            settings.graph_token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": settings.graph_client_id,
                "client_secret": settings.graph_client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
        )
        resp.raise_for_status()

    payload = resp.json()
    token = payload["access_token"]
    expires_in = int(payload.get("expires_in", 3600))
    _token_cache.set(token, expires_in)
    logger.debug("Acquired new Graph token (expires_in=%s)", expires_in)
    return token


# ── Graph helpers ─────────────────────────────────────────────────────────────

def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _get_user_object(
    oid: str,
    token: str,
   # extension_app_id: str,
) -> dict[str, Any]:
    """
    GET /users/{oid} — returns the core user object.
    Selects standard fields + the customerId extension attribute.
    """
    #ext_customer_id = f"extension_{extension_app_id}_customerId"

    select = ",".join([
        "id",
        "displayName",
        "givenName",
        "surname",
        "mail",
        "jobTitle",
        "department",
        "companyName",
        "employeeId",
        "mobilePhone",
        "businessPhones",
        "mobilePhoneMFA",
        #ext_customer_id,
    ])

    async with httpx.AsyncClient() as client:
        resp = await client.get(
            f"{GRAPH_BASE}/users/{oid}",
            params={"$select": select},
            headers=_auth_headers(token),
        )

    if resp.status_code == 404:
        logger.warning("Graph: user %s not found", oid)
        return {}
    resp.raise_for_status()
    return resp.json()


async def _get_mfa_phone(oid: str, token: str) -> Optional[str]:
    """
    GET /users/{oid}/authentication/phoneMethods/{mobileGuid}
    Returns the MFA-enrolled mobile phone number, or None if not enrolled.

    This is the phone written during the invite onboarding flow
    (via graph_clientph.py PATCH/POST pattern).
    """
    url = (
        f"{GRAPH_BASE}/users/{oid}"
        f"/authentication/phoneMethods/{MOBILE_PHONE_METHOD_ID}"
    )
    async with httpx.AsyncClient() as client:
        resp = await client.get(url, headers=_auth_headers(token))

    if resp.status_code == 404:
        return None  # phone not enrolled — valid state
    if resp.status_code == 403:
        logger.error(
            "Missing UserAuthenticationMethod.Read.All permission for user %s", oid
        )
        return None
    resp.raise_for_status()
    return resp.json().get("phoneNumber")

async def invalidatesession(oid: str, settings: Settings) -> None:
    graph_token = await _get_graph_token(settings)
    url =  (
        f"{GRAPH_BASE}/users/{oid}/revokeSigninSessions"
    )
    async with httpx.AsyncClient() as client:
        resp = await client.post(
                    url,
                    headers=_auth_headers(graph_token)
        )
    logger.info("Invalidated Session oid=%s", oid)

async def update_mfa_phone(oid: str, new_phone: str, settings: Settings) -> None:
    """
    Update (or create) the MFA mobile phone for a user.

    Strategy:
      1. Read current phone — store for rollback.
      2. If phone exists → PUT to update.
         If phone absent (404) → POST to create.
      3. If any step after write fails → restore original via PUT/DELETE.

    Graph permissions required:
      UserAuthenticationMethod.ReadWrite.All  (Application, admin-consented)

    Raises:
      httpx.HTTPStatusError on unrecoverable Graph failure.
    """
    graph_token = await _get_graph_token(settings)
    phone_url   = (
        f"{GRAPH_BASE}/users/{oid}"
        f"/authentication/phoneMethods/{MOBILE_PHONE_METHOD_ID}"
    )
    phone_body  = {"phoneNumber": new_phone, "phoneType": "mobile"}
   
    # ── 1. Read current phone for rollback ──────────────────────────────
    original_phone: Optional[str] = None
    phone_existed = False
    async with httpx.AsyncClient() as client:
        check = await client.get(phone_url, headers=_auth_headers(graph_token))
    if check.status_code == 200:
        original_phone = check.json().get("phoneNumber")
        phone_existed  = True
    elif check.status_code not in (404,):
        check.raise_for_status()   # unexpected error — bail before writing

    # ── 2. Write new phone ───────────────────────────────────────────────
    try:
        async with httpx.AsyncClient() as client:
            if phone_existed:
                print(f"shashi entered phone_existed {phone_url} phone body {phone_body} ")
                resp = await client.patch(
                    phone_url,
                    json=phone_body,
                    headers=_auth_headers(graph_token),
                )
                invalidatesession(oid,settings)
            else:
                print(f"shashi not entered phone_existed {GRAPH_BASE}/users/{oid}/authentication/phoneMethods phone body {phone_body}  ")
                resp = await client.patch(
                    f"{GRAPH_BASE}/users/{oid}/authentication/phoneMethods",
                    json=phone_body,
                    headers=_auth_headers(graph_token),
                )
                
        resp.raise_for_status()
        logger.info("MFA phone updated for oid=%s", oid)

    except Exception as write_exc:
        # Write itself failed — nothing was committed, no rollback needed
        logger.error("MFA phone write failed for oid=%s: %s", oid, write_exc)
        raise

    # ── 3. Post-write guard — rollback if we detect corruption ───────────
    # (In practice the write either succeeds fully or fails; this guard
    #  handles edge cases like partial Graph replication lag.)
    try:
        async with httpx.AsyncClient() as client:
            verify = await client.get(phone_url, headers=_auth_headers(graph_token))
        verify.raise_for_status()
        written = verify.json().get("phoneNumber")
        written = written.replace(" ", "")
        if written != new_phone:
            raise ValueError(f"Graph verify mismatch: expected {new_phone}, got {written}")

    except Exception as verify_exc:
        logger.error(
            "Post-write verify failed for oid=%s, rolling back: %s", oid, verify_exc
        )
        # Rollback to original state
        try:
            async with httpx.AsyncClient() as client:
                if original_phone:
                    await client.put(
                        phone_url,
                        json={"phoneNumber": original_phone, "phoneType": "mobile"},
                        headers=_auth_headers(graph_token),
                    )
                else:
                    # Phone didn't exist before — delete what we just created
                    await client.delete(phone_url, headers=_auth_headers(graph_token))
            logger.info("Rollback complete for oid=%s", oid)
        except Exception as rb_exc:
            logger.error("Rollback also failed for oid=%s: %s", oid, rb_exc)
        raise verify_exc   # surface to caller → 502 to SPA

# ── Public interface ──────────────────────────────────────────────────────────

async def fetch_user_profile(oid: str, settings: Settings) -> UserProfile:
    """
    Fetch full profile for a user by their AAD oid.
    Combines:
      - /users/{oid}          → display name, email, job info, extension attrs
      - /users/{oid}/auth/phoneMethods/{guid} → MFA-enrolled mobile phone
    """
    graph_token = await _get_graph_token(settings)

    # Run both calls; phone 404 is non-fatal
    #user_obj = await _get_user_object(oid, graph_token, EXTENSION_APP_ID)
    user_obj = await _get_user_object(oid, graph_token)
    mfa_phone = await _get_mfa_phone(oid, graph_token)

    #ext_key = f"extension_{EXTENSION_APP_ID}_customerId"

    # businessPhones is a list; take first entry if present
    business_phones: list[str] = user_obj.get("businessPhones") or []

    return UserProfile(
        oid=oid,
        display_name=user_obj.get("displayName"),
        given_name=user_obj.get("givenName"),
        surname=user_obj.get("surname"),
        email=user_obj.get("mail"),
        job_title=user_obj.get("jobTitle"),
        department=user_obj.get("department"),
        company_name=user_obj.get("companyName"),
        employee_id=user_obj.get("employeeId"),
        phone=PhoneProfile(
            mobile_phone=user_obj.get("mobilePhone"),
            mobile_phone_mfa =mfa_phone ,
            office_phone=business_phones[0] if business_phones else None,
        ),
        #customer_id=user_obj.get(ext_key),
    )
