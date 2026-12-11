"""JWT inspection. Claims are decoded WITHOUT verification by default (inspection tool);
signature verification is opt-in and only meaningful for the id_token (aud = client_id)."""
from __future__ import annotations

import time
from dataclasses import dataclass

import jwt
import requests


@dataclass
class DecodedJwt:
    header: dict
    claims: dict

    @property
    def seconds_to_expiry(self) -> float | None:
        exp = self.claims.get("exp")
        return None if exp is None else exp - time.time()


def decode_unverified(token: str) -> DecodedJwt:
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False, "verify_aud": False,
                                        "verify_exp": False, "verify_iss": False})
    return DecodedJwt(header, claims)


def try_decode(token: str | None) -> DecodedJwt | None:
    """Returns None for missing/opaque tokens instead of raising."""
    if not token:
        return None
    try:
        return decode_unverified(token)
    except jwt.PyJWTError:
        return None


def verify_id_token(token: str, *, metadata_url: str, client_id: str, timeout: float = 30) -> dict:
    """Verify signature, aud, exp and iss against the tenant's published OIDC metadata."""
    meta = requests.get(metadata_url, timeout=timeout)
    meta.raise_for_status()
    meta = meta.json()
    signing_key = jwt.PyJWKClient(meta["jwks_uri"]).get_signing_key_from_jwt(token)
    return jwt.decode(token, signing_key.key, algorithms=["RS256"], audience=client_id,
                      issuer=meta["issuer"], leeway=60)
