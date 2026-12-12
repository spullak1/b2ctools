"""Journey drivers for V1 and V2 sign-in (password / email OTP first factor, optional email/SMS MFA),
plus refresh-token exchange and claim validation. Returns data; never prints."""
from __future__ import annotations

from dataclasses import dataclass, field
from time import perf_counter
from typing import Callable

from .claims_validator import Check, validate_access_token, validate_id_token
from .config_loader import Account, AppConfig
from .http_client import ApiResponse
from .jwt_helper import DecodedJwt, try_decode
from .logger import get_logger
from .nativeauth_v1 import NativeAuthV1
from .nativeauth_v2 import NativeAuthV2, UntrustedLink

log = get_logger("flows")
MAX_V2_STEPS = 15
TOKEN_KEYS = ("access_token", "id_token", "refresh_token", "expires_in", "token_type", "scope")

# provider(prompt, account_key) -> one-time passcode
OtpProvider = Callable[[str, str], str]


class OtpUnavailable(Exception):
    """No OTP could be obtained (non-interactive run, no override)."""


class FlowEnd(Exception):
    def __init__(self, outcome: str, message: str):
        super().__init__(message)
        self.outcome, self.message = outcome, message


@dataclass
class FlowStep:
    name: str
    status: int
    elapsed_ms: float
    note: str = ""


@dataclass
class FlowResult:
    version: str
    account_key: str
    outcome: str = "error"       # tokens | redirect | enroll_required | otp_required | error
    error: str | None = None
    tokens: dict = field(default_factory=dict)
    steps: list[FlowStep] = field(default_factory=list)
    mfa_performed: bool = False
    mfa_channel: str | None = None
    total_ms: float = 0.0

    @property
    def success(self) -> bool:
        return self.outcome == "tokens"

    @property
    def http_calls(self) -> int:
        return len(self.steps)


@dataclass
class RefreshOutcome:
    ok: bool
    status: int
    error: str | None = None
    rotated: bool = False
    has_id_token: bool = False
    same_subject: bool | None = None
    tokens: dict = field(default_factory=dict)


@dataclass
class Journey:
    version: str
    account: Account
    flow: FlowResult
    id_jwt: DecodedJwt | None = None
    access_jwt: DecodedJwt | None = None
    checks: list[Check] = field(default_factory=list)
    refresh: RefreshOutcome | None = None

    @property
    def id_claims(self) -> dict:
        return self.id_jwt.claims if self.id_jwt else {}


# ---------------------------------------------------------------- helpers
def _step(res: FlowResult, name: str, r: ApiResponse) -> ApiResponse:
    note = r.error_code or ""
    if r.sub_error:
        note += f"/{r.sub_error}"
    res.steps.append(FlowStep(name, r.status, round(r.elapsed_ms, 1), note))
    return r


def _describe(r: ApiResponse) -> str:
    if r.status == 0:
        return f"transport error: {r.text}"
    base = f"HTTP {r.status} {r.error_code or ''}".strip()
    if r.sub_error:
        base += f" ({r.sub_error})"
    if r.correlation_id:
        base += f" correlation_id={r.correlation_id}"
    return base


def _tokens(r: ApiResponse) -> dict:
    return {k: r.json[k] for k in TOKEN_KEYS if k in r.json}


def _finish(res: FlowResult, t0: float) -> FlowResult:
    res.total_ms = round((perf_counter() - t0) * 1000, 1)
    return res


def _guard(res: FlowResult, t0: float, fn) -> FlowResult:
    try:
        fn()
    except OtpUnavailable as e:
        res.outcome, res.error = "otp_required", str(e)
    except FlowEnd as e:
        res.outcome, res.error = e.outcome, e.message
    except UntrustedLink as e:
        res.outcome, res.error = "error", str(e)
    return _finish(res, t0)


# ---------------------------------------------------------------- V1
def signin_v1(client: NativeAuthV1, account: Account, otp: OtpProvider) -> FlowResult:
    res, t0 = FlowResult("v1", account.key), perf_counter()
    client.http.new_flow()

    def run() -> None:
        ctype = "password redirect" if account.first_factor == "password" else "oob redirect"
        r = _step(res, "initiate", client.initiate(account.username, ctype))
        if r.get("challenge_type") == "redirect":
            raise FlowEnd("redirect", "initiate returned redirect (web fallback required)")
        if not r.ok:
            raise FlowEnd("error", f"initiate: {_describe(r)}")
        token = r.get("continuation_token")

        r = _step(res, "challenge", client.challenge(token, ctype))
        if r.get("challenge_type") == "redirect":
            raise FlowEnd("redirect", "challenge returned redirect")
        if not r.ok:
            raise FlowEnd("error", f"challenge: {_describe(r)}")
        token, selected = r.get("continuation_token"), r.get("challenge_type")

        if selected == "password":
            r = _step(res, "token(password)", client.token_password(token, account.password or ""))
        elif selected == "oob":
            code = otp(f"Enter the email OTP for {account.username} "
                       f"({r.get('challenge_target_label')}, {r.get('code_length')} digits)", account.key)
            r = _step(res, "token(oob)", client.token_oob(token, code))
        else:
            raise FlowEnd("error", f"unexpected challenge_type {selected!r}")

        if not r.ok and r.sub_error == "mfa_required":
            r = _v1_mfa(res, client, account, otp, r)
        if not r.ok and r.sub_error == "registration_required":
            raise FlowEnd("enroll_required", "tenant requires strong-auth method registration (not automated)")
        if not r.ok:
            raise FlowEnd("error", f"token: {_describe(r)}")
        res.tokens, res.outcome = _tokens(r), "tokens"

    return _guard(res, t0, run)


def _v1_mfa(res: FlowResult, client: NativeAuthV1, account: Account, otp: OtpProvider,
            token_error: ApiResponse) -> ApiResponse:
    r = _step(res, "introspect", client.introspect(token_error.get("continuation_token")))
    methods = r.get("methods") or []
    if not r.ok or not methods:
        raise FlowEnd("error", f"introspect: {_describe(r)} methods={len(methods)}")
    method = next((m for m in methods if m.get("challenge_channel") == account.mfa_channel), methods[0])
    r = _step(res, "challenge(mfa)", client.challenge(r.get("continuation_token"), "oob redirect", method_id=method["id"]))
    if not r.ok:
        raise FlowEnd("error", f"mfa challenge: {_describe(r)}")
    code = otp(f"Enter the MFA {method.get('challenge_channel')} code for {account.username} "
               f"({method.get('login_hint') or r.get('challenge_target_label')})", account.key)
    r = _step(res, "token(mfa_oob)", client.token_mfa_oob(r.get("continuation_token"), code))
    if r.ok:
        res.mfa_performed, res.mfa_channel = True, method.get("challenge_channel")
    return r


# ---------------------------------------------------------------- V2
def signin_v2(client: NativeAuthV2, account: Account, otp: OtpProvider) -> FlowResult:
    res, t0 = FlowResult("v2", account.key), perf_counter()
    client.http.new_flow()

    def run() -> None:
        r = _step(res, "authorize-challenge", client.authorize_challenge())
        if r.status != 401 or not r.get("sign_in"):
            raise FlowEnd("error", f"expected 401 with sign_in link; got {_describe(r)}")
        token = r.get("continuation_token")
        r = _step(res, "signin/start", client.post_link(
            r.get("sign_in"), {"continuationToken": token, "username": account.username}))

        first_done, current_type = False, None
        for _ in range(MAX_V2_STEPS):
            if not r.ok:
                raise FlowEnd("error", _describe(r))
            body = r.json
            state, action = body.get("state"), body.get("action")
            token = body.get("continuationToken", token)

            if state == "continue":
                r2 = _step(res, "authorize-challenge(resume)",
                           client.resume_authorization(body["_links"]["continue"]["href"], token))
                if not r2.ok or not r2.get("code"):
                    raise FlowEnd("error", f"resume: {_describe(r2)}")
                r3 = _step(res, "token(authorization_code)", client.exchange_code(r2.get("code")))
                if not r3.ok:
                    raise FlowEnd("error", f"code exchange: {_describe(r3)}")
                res.tokens, res.outcome = _tokens(r3), "tokens"
                return
            if state == "redirect":
                raise FlowEnd("redirect", "service returned state=redirect (browser fallback)")
            if state != "interactionRequired":
                raise FlowEnd("error", f"unexpected state {state!r}")

            if action == "challenge":
                href, current_type = _v2_pick_method(body, account, first_done)
                r = _step(res, f"challenge({current_type})", client.post_link(href, {"continuationToken": token}))
            elif action == "verify":
                mtype = body.get("type") or current_type
                href = body["_links"]["verify"]["href"]
                if mtype == "password":
                    payload = {"password": account.password or ""}
                else:
                    label = "MFA" if first_done else "sign-in"
                    code = otp(f"Enter the {label} {mtype} code for {account.username} "
                               f"({body.get('hint')}, {body.get('codeLength')} digits)", account.key)
                    payload = {"otp": code}
                r = _step(res, f"verify({mtype})", client.post_link(href, {"continuationToken": token, **payload}))
                if r.ok:
                    if first_done:
                        res.mfa_performed, res.mfa_channel = True, mtype
                    first_done = True
            elif action in ("enroll", "activate"):
                raise FlowEnd("enroll_required", f"service requires inline method registration (action={action}); not automated")
            else:
                raise FlowEnd("error", f"unsupported action {action!r}")
        raise FlowEnd("error", f"exceeded {MAX_V2_STEPS} steps")

    return _guard(res, t0, run)


def _v2_pick_method(body: dict, account: Account, first_done: bool) -> tuple[str, str]:
    methods = (body.get("_embedded") or {}).get("methods") or []
    if not methods:
        link = (body.get("_links") or {}).get("challenge")
        if link:
            return link["href"], body.get("type") or "unknown"
        raise FlowEnd("error", "challenge action with neither methods nor challenge link")
    want = account.mfa_channel if first_done else ("password" if account.first_factor == "password" else "email")
    chosen = next((m for m in methods if m.get("type") == want), None)
    if chosen is None:
        if len(methods) != 1:
            raise FlowEnd("error", f"no {want!r} method offered; got {[m.get('type') for m in methods]}")
        chosen = methods[0]
    return chosen["_links"]["challenge"]["href"], chosen["type"]


# ---------------------------------------------------------------- orchestration
def sign_in(version: str, client, account: Account, otp: OtpProvider) -> FlowResult:
    return (signin_v1 if version == "v1" else signin_v2)(client, account, otp)


def do_refresh(client, journey: Journey) -> RefreshOutcome:
    rt = journey.flow.tokens.get("refresh_token")
    if not rt:
        return RefreshOutcome(False, 0, "no refresh_token issued (is offline_access in scopes?)")
    r = client.refresh(rt)
    if not r.ok:
        return RefreshOutcome(False, r.status, _describe(r))
    toks = _tokens(r)
    new_id = try_decode(toks.get("id_token"))
    same = None
    if new_id and journey.id_jwt:
        same = new_id.claims.get("sub") == journey.id_jwt.claims.get("sub")
    return RefreshOutcome(True, r.status, rotated=bool(toks.get("refresh_token")) and toks["refresh_token"] != rt,
                          has_id_token=bool(new_id), same_subject=same, tokens=toks)


def run_journey(version: str, client, cfg: AppConfig, account: Account, otp: OtpProvider,
                *, refresh: bool = True) -> Journey:
    flow = sign_in(version, client, account, otp)
    j = Journey(version, account, flow)
    if not flow.success:
        return j
    j.id_jwt = try_decode(flow.tokens.get("id_token"))
    j.access_jwt = try_decode(flow.tokens.get("access_token"))
    if j.id_jwt:
        j.checks += validate_id_token(j.id_jwt.claims, client_id=cfg.client_id(version),
                                      tenant_id=cfg.tenant_id, username=account.username,
                                      expect_mfa=account.mfa)
    else:
        j.checks.append(Check("id_token issued and decodable", False, "scope must include openid"))
    if j.access_jwt:
        j.checks += validate_access_token(j.access_jwt.claims, tenant_id=cfg.tenant_id)
    if refresh:
        j.refresh = do_refresh(client, j)
    return j
