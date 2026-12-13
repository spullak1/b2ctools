"""
auth.py
-------
Validates the Azure AD B2C access_token sent by the SPA.

Flow:
  1. Fetch JWKS from B2C policy metadata (cached in-process).
  2. Decode + verify the JWT (RS256).
  3. Check issuer and audience match this BFF's client_id.
  4. Return the validated claims dict — callers use claims["oid"].

The B2C policy emits only `oid` beyond the standard JWT claims,
so we keep the validation surface minimal and correct.
"""

import time
import logging
from typing import Any

import httpx
import jwt
from jwt import PyJWKClient, PyJWKClientError
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from config import Settings, get_settings

logger = logging.getLogger(__name__)

bearer_scheme = HTTPBearer()
#bearer_scheme = HTTPBearer(auto_error=False)

# ── JWKS client (caches keys, refreshes on unknown kid) ──────────────────────

_jwks_client_cache: dict[str, tuple[PyJWKClient, float]] = {}
_JWKS_TTL = 3600  # re-fetch keys at most once per hour


def _get_jwks_client(jwks_uri: str) -> PyJWKClient:
    """Return a cached PyJWKClient for the given JWKS URI."""
    entry = _jwks_client_cache.get(jwks_uri)
    if entry is None or (time.time() - entry[1]) > _JWKS_TTL:
        client = PyJWKClient(jwks_uri, cache_keys=True)
        _jwks_client_cache[jwks_uri] = (client, time.time())
        return client
    return entry[0]


# ── Token validation ──────────────────────────────────────────────────────────

def validate_b2c_token(
    raw_token: str,
    settings: Settings,
) -> dict[str, Any]:
    """
    Validate a B2C-issued JWT and return its claims.
    Raises HTTPException(401) on any validation failure.
    """
    try:
        jwks_client = _get_jwks_client(settings.b2c_jwks_uri)
        signing_key = jwks_client.get_signing_key_from_jwt(raw_token)
    except PyJWKClientError as exc:
        logger.warning("JWKS key lookup failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unable to fetch signing keys",
        )

    try:
        claims = jwt.decode(
            raw_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.bff_client_id,
            issuer=settings.b2c_issuer,
            options={
                "verify_exp": True,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.InvalidAudienceError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token audience mismatch — check BFF client_id",
        )
    except jwt.InvalidIssuerError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token issuer mismatch — check B2C tenant and policy name",
        )
    except jwt.PyJWTError as exc:
        logger.warning("JWT decode error: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    oid = claims.get("oid") or claims.get("sub")
    if not oid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing oid claim — check B2C RP OutputClaims",
        )

    enforce_policy(claims, settings)          # NEW: which policies may call this API
    return claims


# ── Policy allow-list (NEW) ───────────────────────────────────────────────────
# The signature/issuer/audience checks above are tenant-wide: they accept a token
# from ANY policy in the tenant.  Now that two flows (SignInAdaptive and
# InvitePasswordSet) legitimately reach this API, say explicitly which ones.

def policy_of(claims: dict[str, Any]) -> str:
    return str(claims.get("tfp") or claims.get("acr") or "").strip()


def enforce_policy(
    claims: dict[str, Any],
    settings: Settings,
    allowed: list[str] | None = None,
) -> None:
    """Raise 401/403 unless the token's policy (tfp/acr claim) is allowed."""
    allowed_l = {p.lower() for p in (allowed if allowed is not None else settings.allowed_policies)}
    policy = policy_of(claims)
    if not policy:
        if settings.require_policy_claim:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has no tfp/acr claim - cannot verify issuing policy",
            )
        logger.warning("Token has no tfp/acr claim; allowed because REQUIRE_POLICY_CLAIM=false")
        return
    if policy.lower() not in allowed_l:
        logger.warning("Rejected token from policy %s", policy)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token was issued by a policy this API does not accept",
        )


# ── FastAPI dependency ────────────────────────────────────────────────────────

def get_current_user_oid(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> str:
    """
    FastAPI dependency.
    Validates the Bearer token and returns the user's AAD object ID (oid).
    Usage:  oid: str = Depends(get_current_user_oid)
    """
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header missing",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims = validate_b2c_token(credentials.credentials, settings)
    oid = claims.get("oid") or claims.get("sub")
    if not oid:
        raise HTTPException (status_code=401, detail="toaken missing oid/sub claim")
    return oid


def get_current_claims(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """FastAPI dependency returning the full validated claim set (NEW)."""
    return validate_b2c_token(credentials.credentials, settings)
