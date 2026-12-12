from pydantic import BaseModel, Field
from typing import Optional


class PhoneProfile(BaseModel):
    """Phone number as stored via the Authentication Methods API (MFA-enrolled)."""
    mobile_phone: Optional[str] = None         # from phoneMethods (MFA enrolled)
    office_phone: Optional[str] = None         # businessPhones[0] from user object
    mobile_phone_mfa: Optional[str] = None 


class UserProfile(BaseModel):
    """
    Profile returned to the SPA.
    oid is the stable AAD object ID — never changes even if email changes.
    """
    oid: str
    display_name: Optional[str] = None
    given_name: Optional[str] = None
    surname: Optional[str] = None
    email: Optional[str] = None               # mail or signInNames email
    job_title: Optional[str] = None
    department: Optional[str] = None
    company_name: Optional[str] = None
    employee_id: Optional[str] = None

    # Phone (populated from Authentication Methods + user object)
    phone: PhoneProfile = PhoneProfile()

    # Custom extension attribute — strip the extension_<appId>_ prefix in graph_client
   #customer_id: Optional[str] = None

class PhoneUpdateRequest(BaseModel):
    """
    Body for PATCH /api/profile/phone.
    phone_number must be pre-normalized to E.164 (+1XXXXXXXXXX) by the SPA.
    BFF validates format before sending to Graph.
    """
    phone_number: str

# ── Invitation service (NEW) ──────────────────────────────────────────────────

class CreateInviteRequest(BaseModel):
    """Body for POST /api/invites (called by the CLI / admin tool)."""
    email: str
    oid: str                                  # objectId of the already-provisioned B2C user
    ttl_hours: Optional[int] = None           # default: INVITE_TTL_SECONDS


class CreateInviteResponse(BaseModel):
    invite_url: str                           # https://<spa>/invite?inv=<opaque id>  -> goes in the e-mail
    ref: str                                  # short handle for status / revoke (safe to log)
    expires_at: int


class InviteStatusResponse(BaseModel):
    ref: str
    status: str                               # pending | in_progress | used | revoked | expired
    email: str
    created_at: int
    expires_at: int
    hint_count: int
    used_at: Optional[int] = None
    revoked_at: Optional[int] = None
    revoke_reason: Optional[str] = None


class HintResponse(BaseModel):
    """Returned to the SPA when the driver clicks the link."""
    id_token_hint: str
    expires_in: int
    email_masked: str


class InviteIdRequest(BaseModel):
    """
    The opaque invite id travels in the BODY, never in a URL path or query:
    URLs end up in access logs, proxies, APM traces and browser history.
    """
    invite_id: str = Field(min_length=20, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


class CompleteResponse(BaseModel):
    status: str
    already_completed: bool = False


class B2CValidateHintRequest(BaseModel):
    jti: str
