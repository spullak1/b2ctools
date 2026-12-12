"""Claim checks and V1-vs-V2 claim diffing."""
from __future__ import annotations

import time
from dataclasses import dataclass

# Change on every token issuance -> never meaningful in a diff.
VOLATILE = {"exp", "iat", "nbf", "auth_time", "jti", "uti", "rh", "aio", "nonce", "c_hash", "at_hash"}
# Differ by design when V1 and V2 use different app registrations (sub is pairwise per app).
APP_SPECIFIC = {"aud", "azp", "appid", "sub"}
SKEW = 300


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""
    severity: str = "error"      # error | warn

    @property
    def failed_hard(self) -> bool:
        return not self.passed and self.severity == "error"


def hard_failures(checks: list[Check]) -> list[Check]:
    return [c for c in checks if c.failed_hard]


def validate_id_token(claims: dict, *, client_id: str, tenant_id: str,
                      username: str | None = None, expect_mfa: bool = False) -> list[Check]:
    now = time.time()
    out: list[Check] = []
    add = lambda n, ok, d="", sev="error": out.append(Check(n, bool(ok), d, sev))

    add("ver is 2.0", claims.get("ver") == "2.0", f"ver={claims.get('ver')!r}")
    add("aud == client_id", claims.get("aud") == client_id, f"aud={claims.get('aud')!r}")
    add("tid == tenant_id", str(claims.get("tid", "")).lower() == tenant_id.lower(), f"tid={claims.get('tid')!r}")
    add("iss contains tenant_id", tenant_id.lower() in str(claims.get("iss", "")).lower(), f"iss={claims.get('iss')!r}")
    add("exp in the future", claims.get("exp", 0) > now - SKEW, f"exp={claims.get('exp')}")
    add("iat not in the future", claims.get("iat", 0) <= now + SKEW, f"iat={claims.get('iat')}")
    add("nbf not in the future", claims.get("nbf", 0) <= now + SKEW, f"nbf={claims.get('nbf')}")
    add("sub present", bool(claims.get("sub")))
    add("oid present", bool(claims.get("oid")), "oid is expected in external-tenant id_tokens", "warn")

    if username:
        candidates = []
        for k in ("email", "preferred_username", "upn"):
            v = claims.get(k)
            if v:
                candidates.append(str(v).lower())
        emails = claims.get("emails")
        if isinstance(emails, list):
            candidates += [str(e).lower() for e in emails]
        add("user identifier matches username", username.lower() in candidates,
            f"candidates={candidates}", "warn")

    if expect_mfa:
        amr = claims.get("amr") or []
        add("amr contains 'mfa'", "mfa" in amr,
            f"amr={amr!r} (depends on tenant/optional-claims config)", "warn")
    return out


def validate_access_token(claims: dict, *, tenant_id: str) -> list[Check]:
    now = time.time()
    return [
        Check("access token tid == tenant_id", str(claims.get("tid", "")).lower() == tenant_id.lower(), f"tid={claims.get('tid')!r}"),
        Check("access token exp in the future", claims.get("exp", 0) > now - SKEW, f"exp={claims.get('exp')}"),
        Check("access token has aud", bool(claims.get("aud")), "", "warn"),
    ]


def compare_claims(a: dict, b: dict, *, same_app: bool) -> dict:
    ignore = set(VOLATILE) | (set() if same_app else APP_SPECIFIC)
    ka, kb = set(a) - ignore, set(b) - ignore
    differing = {k: (a[k], b[k]) for k in ka & kb if a[k] != b[k]}
    return {"only_v1": sorted(ka - kb), "only_v2": sorted(kb - ka),
            "differing": differing, "identical": sorted(k for k in ka & kb if a[k] == b[k])}
