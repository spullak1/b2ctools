"""
hint_service.py
---------------
Mints the short-lived `id_token_hint` that B2C's InvitePasswordSet journey
validates (PasswordResetTokenHint_ExtractClaims).

Before:  the CLI signed a 48h-30d hint and put it in the e-mail  (a bearer
         credential in the inbox, un-revocable).
Now:     the BFF signs a ~10 minute hint on every click, only after the invite
         store says the invite is still redeemable.  The private key lives with
         the BFF (secret store) instead of an operator's laptop.

Claims must match the policy exactly:
    iss   == Metadata `issuer`          (INVITE_HINT_ISSUER)
    aud   == Metadata `IdTokenAudience` (INVITE_HINT_AUDIENCE = policy URL)
    email   required by the journey
    sub   the user's objectId (lets the journey skip an AAD lookup)
    jti   NEW - lets the optional B2C REST step ask the BFF "is this still valid?"
"""

from __future__ import annotations

import time
from functools import lru_cache

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from config import Settings


@lru_cache(maxsize=4)
def _load_key(path: str):
    if not path:
        raise RuntimeError("INVITE_HINT_PRIVATE_KEY_PATH is not configured")
    with open(path, "rb") as fh:
        return load_pem_private_key(fh.read(), password=None)


def mint_hint(settings: Settings, *, email: str, oid: str, jti: str,
              now: int | None = None) -> tuple[str, int]:
    """Return (signed_jwt, ttl_seconds)."""
    now = int(now if now is not None else time.time())
    ttl = settings.invite_hint_ttl_seconds
    payload = {
        "iss": settings.invite_hint_issuer,
        "aud": settings.invite_hint_audience,
        "iat": now,
        "nbf": now - 30,            # tolerate small clock skew with B2C
        "exp": now + ttl,
        "email": email,
        "sub": oid,
        "jti": jti,
    }
    token = jwt.encode(
        payload,
        _load_key(settings.invite_hint_private_key_path),
        algorithm="RS256",
        headers={"kid": settings.invite_hint_kid, "typ": "JWT"},
    )
    return token, ttl


def mask_email(email: str) -> str:
    """j***@gmail.com — enough for the UI to confirm 'this is your invite'."""
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"
