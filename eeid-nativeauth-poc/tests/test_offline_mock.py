"""Harness self-tests against mocked HTTP - prove the V1/V2 drivers, MFA handling, claim validation,
link-authority checks and secret redaction work, with no tenant. Run: pytest -m offline"""
import json
import time
from urllib.parse import parse_qs

import jwt
import pytest
import responses

from src.auth_flows import run_journey, OtpUnavailable
from src.claims_validator import compare_claims, hard_failures
from src.config_loader import Account, AppConfig
from src.logger import redact
from src.nativeauth_v1 import NativeAuthV1
from src.nativeauth_v2 import NativeAuthV2, UntrustedLink

pytestmark = pytest.mark.offline

TID = "11111111-2222-3333-4444-555555555555"
V1_BASE = "https://t.ciamlogin.com/t.onmicrosoft.com"
V2_BASE = f"https://t.ciamlogin.com/{TID}"
CID1, CID2 = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"


@pytest.fixture
def offline_cfg():
    return AppConfig("t", TID, "openid profile offline_access", 5, False, CID1, V1_BASE, CID2, V2_BASE, "", {})


def acct(mfa=True, channel="email"):
    return Account("u", "user@t.example", "pw", "password", mfa, channel)


def make_tokens(cid, mfa):
    now = int(time.time())
    claims = {"ver": "2.0", "iss": f"https://{TID}.ciamlogin.com/{TID}/v2.0", "aud": cid, "tid": TID,
              "sub": "s", "oid": "o", "iat": now, "nbf": now, "exp": now + 3600,
              "email": "user@t.example", "amr": ["pwd", "mfa"] if mfa else ["pwd"]}
    idt = jwt.encode(claims, "k"*32, algorithm="HS256", headers={"kid": "x"})
    return {"token_type": "Bearer", "expires_in": 3600, "access_token": jwt.encode({"tid": TID, "aud": "g", "exp": now + 3600}, "k"*32),
            "id_token": idt, "refresh_token": "rt-" + str(time.time())}


def otp_ok(prompt, key):
    return "12345678"


def form(req):
    return {k: v[0] for k, v in parse_qs(req.body).items()}


# ------------------------------------------------------------------ V1
def v1_mock(mfa=True):
    def challenge(req):
        f = form(req)
        body = ({"continuation_token": "c5", "challenge_type": "oob", "challenge_channel": "email", "code_length": 8}
                if "id" in f else {"continuation_token": "c2", "challenge_type": "password"})
        return 200, {}, json.dumps(body)

    def token(req):
        f = form(req)
        g = f["grant_type"]
        if g == "password":
            if mfa:
                return 400, {}, json.dumps({"error": "invalid_grant", "suberror": "mfa_required", "continuation_token": "c3"})
            return 200, {}, json.dumps(make_tokens(CID1, False))
        if g == "mfa_oob":
            assert f["oob"] == "12345678" and f["continuation_token"] == "c5"
            return 200, {}, json.dumps(make_tokens(CID1, True))
        if g == "refresh_token":
            return 200, {}, json.dumps(make_tokens(CID1, mfa))
        return 400, {}, json.dumps({"error": "invalid_grant"})

    responses.add(responses.POST, f"{V1_BASE}/oauth2/v2.0/initiate", json={"continuation_token": "c1"})
    responses.add_callback(responses.POST, f"{V1_BASE}/oauth2/v2.0/challenge", callback=challenge, content_type="application/json")
    responses.add(responses.POST, f"{V1_BASE}/oauth2/v2.0/introspect", json={
        "continuation_token": "c4", "methods": [{"id": "m1", "challenge_type": "oob", "challenge_channel": "email", "login_hint": "u***"}]})
    responses.add_callback(responses.POST, f"{V1_BASE}/oauth2/v2.0/token", callback=token, content_type="application/json")


@responses.activate
@pytest.mark.parametrize("mfa", [True, False])
def test_v1_journey(offline_cfg, mfa):
    v1_mock(mfa)
    j = run_journey("v1", NativeAuthV1(offline_cfg), offline_cfg, acct(mfa), otp_ok)
    assert j.flow.success, j.flow.error
    assert j.flow.mfa_performed is mfa
    assert [s.name for s in j.flow.steps][:3] == ["initiate", "challenge", "token(password)"]
    assert not hard_failures(j.checks), [(c.name, c.detail) for c in hard_failures(j.checks)]
    assert j.refresh.ok and j.refresh.rotated


@responses.activate
def test_v1_otp_unavailable_is_reported_not_raised(offline_cfg):
    v1_mock(True)
    def no_otp(p, k):
        raise OtpUnavailable(p)
    j = run_journey("v1", NativeAuthV1(offline_cfg), offline_cfg, acct(), no_otp)
    assert j.flow.outcome == "otp_required"


# ------------------------------------------------------------------ V2
def v2_mock(mfa=True):
    M = f"/{TID}/api/v2.0/auth/methods"
    hal = lambda **kw: json.dumps(kw)

    def authz(req):
        if "continuation_token" in form(req):
            return 200, {}, json.dumps({"code": "authcode"})
        return 401, {}, json.dumps({"error": "InsufficientAuthorization", "continuation_token": "k1",
                                    "sign_in": f"/{TID}/api/v2.0/signin/start"})

    def token(req):
        g = form(req)["grant_type"]
        assert g in ("authorization_code", "refresh_token")
        return 200, {}, json.dumps(make_tokens(CID2, mfa))

    ctype = {"content_type": "application/hal+json"}
    responses.add_callback(responses.POST, f"{V2_BASE}/oauth2/v2.0/authorize-challenge", callback=authz, content_type="application/json")
    responses.add_callback(responses.POST, f"{V2_BASE}/oauth2/v2.0/token", callback=token, content_type="application/json")
    responses.add(responses.POST, f"{V2_BASE}/api/v2.0/signin/start", **ctype, body=hal(
        continuationToken="k2", state="interactionRequired", action="challenge",
        _embedded={"methods": [{"id": "p1", "type": "password", "_links": {"challenge": {"href": f"{M}/password/p1/challenge"}}}]}))
    responses.add(responses.POST, f"https://t.ciamlogin.com{M}/password/p1/challenge", **ctype, body=hal(
        continuationToken="k3", state="interactionRequired", action="verify", type="password",
        _links={"verify": {"href": f"{M}/password/p1/verify"}}))
    after_pw = (hal(continuationToken="k4", state="interactionRequired", action="challenge", _embedded={"methods": [
        {"id": "e1", "type": "email", "hint": "u***", "_links": {"challenge": {"href": f"{M}/email/e1/challenge"}}},
        {"id": "s1", "type": "sms", "hint": "***01", "_links": {"challenge": {"href": f"{M}/sms/s1/challenge"}}}]})
                if mfa else hal(continuationToken="k6", state="continue", _links={"continue": {"href": f"/{TID}/oauth2/v2.0/authorize-challenge"}}))
    responses.add(responses.POST, f"https://t.ciamlogin.com{M}/password/p1/verify", **ctype, body=after_pw)
    responses.add(responses.POST, f"https://t.ciamlogin.com{M}/email/e1/challenge", **ctype, body=hal(
        continuationToken="k5", state="interactionRequired", action="verify", type="email", hint="u***", codeLength=8,
        _links={"verify": {"href": f"{M}/email/e1/verify"}}))

    def verify_email(req):
        assert json.loads(req.body)["otp"] == "12345678"
        return 200, {}, hal(continuationToken="k6", state="continue", _links={"continue": {"href": f"/{TID}/oauth2/v2.0/authorize-challenge"}})
    responses.add_callback(responses.POST, f"https://t.ciamlogin.com{M}/email/e1/verify", callback=verify_email, content_type="application/hal+json")


@responses.activate
@pytest.mark.parametrize("mfa", [True, False])
def test_v2_journey(offline_cfg, mfa):
    v2_mock(mfa)
    j = run_journey("v2", NativeAuthV2(offline_cfg), offline_cfg, acct(mfa, "email"), otp_ok)
    assert j.flow.success, j.flow.error
    assert j.flow.mfa_performed is mfa
    assert j.flow.mfa_channel == ("email" if mfa else None)
    assert j.flow.steps[-1].name == "token(authorization_code)"
    assert not hard_failures(j.checks), [(c.name, c.detail) for c in hard_failures(j.checks)]
    assert j.refresh.ok


@responses.activate
def test_v2_redirect_state_stops_cleanly(offline_cfg):
    responses.add(responses.POST, f"{V2_BASE}/oauth2/v2.0/authorize-challenge", status=401, json={
        "continuation_token": "k1", "sign_in": f"/{TID}/api/v2.0/signin/start"})
    responses.add(responses.POST, f"{V2_BASE}/api/v2.0/signin/start", json={"state": "redirect"})
    j = run_journey("v2", NativeAuthV2(offline_cfg), offline_cfg, acct(), otp_ok)
    assert j.flow.outcome == "redirect"


@responses.activate
def test_v2_enroll_action_reported(offline_cfg):
    responses.add(responses.POST, f"{V2_BASE}/oauth2/v2.0/authorize-challenge", status=401, json={
        "continuation_token": "k1", "sign_in": f"/{TID}/api/v2.0/signin/start"})
    responses.add(responses.POST, f"{V2_BASE}/api/v2.0/signin/start", json={
        "state": "interactionRequired", "action": "enroll", "continuationToken": "k2"})
    j = run_journey("v2", NativeAuthV2(offline_cfg), offline_cfg, acct(), otp_ok)
    assert j.flow.outcome == "enroll_required"


def test_v2_refuses_links_to_foreign_authority(offline_cfg):
    v2 = NativeAuthV2(offline_cfg)
    with pytest.raises(UntrustedLink):
        v2.resolve("https://evil.example/steal")
    assert v2.resolve("/x/y").startswith("https://t.ciamlogin.com/")


# ------------------------------------------------------------------ helpers
def test_redaction_masks_secrets():
    out = redact({"password": "p", "nested": {"continuation_token": "t", "ok": 1}, "list": [{"otp": "1"}], "codeLength": 8})
    assert out == {"password": "***", "nested": {"continuation_token": "***", "ok": 1}, "list": [{"otp": "***"}], "codeLength": 8}


def test_compare_claims_ignores_volatile_and_app_specific():
    a = {"ver": "2.0", "exp": 1, "aud": "x", "sub": "a", "amr": ["pwd"]}
    b = {"ver": "2.0", "exp": 2, "aud": "y", "sub": "b", "amr": ["pwd", "mfa"], "extra": 1}
    d = compare_claims(a, b, same_app=False)
    assert d["only_v2"] == ["extra"] and list(d["differing"]) == ["amr"]
