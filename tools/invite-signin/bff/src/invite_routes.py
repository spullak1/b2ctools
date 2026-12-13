"""
invite_routes.py
----------------
HTTP surface of the invitation service ("Choice 2": the e-mail link opens the
SPA; MSAL starts the B2C request; the BFF is the control point).

  Machine callers
    POST /api/invites                     create invite              (X-Api-Key: admin)
    GET  /api/invites/{ref}               status                     (X-Api-Key: admin)
    POST /api/invites/{ref}/revoke        revoke                     (X-Api-Key: admin)
    POST /api/b2c/validate-hint           B2C REST step (optional)   (X-Api-Key: b2c)

  Driver (browser)
    POST /api/invites/hint               mint a ~10 min id_token_hint   (no auth, rate limited)  body: {invite_id}
    POST /api/invites/complete           consume the invite             (Bearer, invite policy)    body: {invite_id}
"""

from __future__ import annotations

import hmac
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from functools import lru_cache

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from auth import enforce_policy, get_current_claims, policy_of
from config import Settings, get_settings
from hint_service import mask_email, mint_hint
from invites import InviteError, InviteStore
from models import (
    B2CValidateHintRequest, CompleteResponse, CreateInviteRequest,
    CreateInviteResponse, HintResponse, InviteIdRequest, InviteStatusResponse,
)

logger = logging.getLogger(__name__)
router = APIRouter()


# ── dependencies ──────────────────────────────────────────────────────────────

@lru_cache
def _store_for(path: str) -> InviteStore:
    return InviteStore(path)


def get_store(settings: Settings = Depends(get_settings)) -> InviteStore:
    return _store_for(settings.invite_db_path)


def _check_key(supplied: str | None, expected: str, who: str) -> None:
    if not expected:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, f"{who} access is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")


def require_admin(x_api_key: str | None = Header(default=None),
                  settings: Settings = Depends(get_settings)) -> None:
    _check_key(x_api_key, settings.invite_admin_api_key, "Invite admin")


def require_b2c(x_api_key: str | None = Header(default=None),
                settings: Settings = Depends(get_settings)) -> None:
    _check_key(x_api_key, settings.b2c_rest_api_key, "B2C REST")


class _IpLimiter:
    """Tiny sliding-window limiter (per process).  Use the gateway/WAF in prod."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, per_minute: int, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= per_minute:
                return False
            q.append(now)
            return True


_ip_limiter = _IpLimiter()


# ── business errors -> JSON the SPA can switch on ─────────────────────────────

def invite_error_response(exc: InviteError) -> JSONResponse:
    return JSONResponse(status_code=exc.http_status,
                        content={"detail": {"code": exc.code, "message": exc.message}})


# ── admin / CLI ───────────────────────────────────────────────────────────────

@router.post("/api/invites", response_model=CreateInviteResponse,
             status_code=201, dependencies=[Depends(require_admin)])
def create_invite(body: CreateInviteRequest,
                  settings: Settings = Depends(get_settings),
                  store: InviteStore = Depends(get_store)):
    ttl = (body.ttl_hours * 3600) if body.ttl_hours else settings.invite_ttl_seconds
    raw_id, inv = store.create(body.email, body.oid, ttl)
    logger.info("Invite created ref=%s oid=%s expires_at=%s", inv.ref, inv.oid, inv.expires_at)
    return CreateInviteResponse(
        invite_url=f"{settings.spa_invite_url}?inv={raw_id}",
        ref=inv.ref, expires_at=inv.expires_at,
    )


@router.get("/api/invites/{ref}", response_model=InviteStatusResponse,
            dependencies=[Depends(require_admin)])
def invite_status(ref: str, store: InviteStore = Depends(get_store)):
    inv = store.get_by_ref(ref)
    return InviteStatusResponse(
        ref=inv.ref, status=inv.status, email=inv.email, created_at=inv.created_at,
        expires_at=inv.expires_at, hint_count=inv.hint_count, used_at=inv.used_at,
        revoked_at=inv.revoked_at, revoke_reason=inv.revoke_reason)


@router.post("/api/invites/{ref}/revoke", response_model=InviteStatusResponse,
             dependencies=[Depends(require_admin)])
def revoke_invite(ref: str, store: InviteStore = Depends(get_store)):
    inv = store.revoke(ref)
    logger.info("Invite revoked ref=%s status=%s", inv.ref, inv.status)
    return InviteStatusResponse(
        ref=inv.ref, status=inv.status, email=inv.email, created_at=inv.created_at,
        expires_at=inv.expires_at, hint_count=inv.hint_count, used_at=inv.used_at,
        revoked_at=inv.revoked_at, revoke_reason=inv.revoke_reason)


# ── driver ────────────────────────────────────────────────────────────────────

@router.post("/api/invites/hint", response_model=HintResponse)
def issue_hint(body: InviteIdRequest, request: Request, response: Response,
               settings: Settings = Depends(get_settings),
               store: InviteStore = Depends(get_store)):
    """
    The driver clicked the e-mail link; the SPA asks for a hint.
    The store decides (pending / in_progress -> yes; used / revoked / expired -> 410).
    """
    response.headers["Cache-Control"] = "no-store"
    client_ip = request.client.host if request.client else "unknown"
    if not _ip_limiter.allow(client_ip, settings.invite_hint_ip_per_minute):
        raise InviteError("rate_limited", "Too many requests. Please wait a minute and try again.", 429)

    jti = str(uuid.uuid4())
    invite = store.issue_hint(body.invite_id, jti, settings.invite_hint_ttl_seconds,
                              settings.invite_hint_max_per_hour)          # may raise InviteError
    token, ttl = mint_hint(settings, email=invite.email, oid=invite.oid, jti=jti)
    logger.info("Hint issued ref=%s jti=%s count=%s", invite.ref, jti, invite.hint_count)
    return HintResponse(id_token_hint=token, expires_in=ttl, email_masked=mask_email(invite.email))


@router.post("/api/invites/complete", response_model=CompleteResponse)
def complete_invite(body: InviteIdRequest,
                    claims: dict = Depends(get_current_claims),
                    settings: Settings = Depends(get_settings),
                    store: InviteStore = Depends(get_store)):
    """
    Called by the SPA after MSAL finished the InvitePasswordSet journey.
    The bearer token proves WHO (oid) and WHICH policy (tfp) - so only the
    invited user, having just completed the invite journey, can consume it.
    """
    logger.info("info complete_invite.......entering")
    logger.debug("debug complete_invite.......entering")
    enforce_policy(claims, settings, allowed=settings.invite_policies)
    oid = claims.get("oid") or claims.get("sub")
    invite, newly = store.complete(body.invite_id, oid)
    logger.info("Invite completed ref=%s newly=%s policy=%s", invite.ref, newly, policy_of(claims))
    return CompleteResponse(status="used", already_completed=not newly)


# ── B2C REST technical profile (optional hardening, phase 2) ──────────────────

@router.post("/api/b2c/validate-hint", dependencies=[Depends(require_b2c)])
def b2c_validate_hint(body: B2CValidateHintRequest, store: InviteStore = Depends(get_store)):
    """
    Contract of an Azure AD B2C RESTful technical profile:
      200 + JSON          -> journey continues
      409 + {version, status, userMessage} -> journey stops, userMessage is shown
    """
    ok, reason = store.validate_hint(body.jti)
    if ok:
        return {}
    logger.info("B2C hint validation refused jti=%s reason=%s", body.jti, reason)
    return JSONResponse(status_code=409, content={
        "version": "1.0.0", "status": 409,
        "userMessage": "This invitation link is no longer valid. Please sign in, or ask your manager for a new invitation.",
        "developerMessage": reason,
    })
